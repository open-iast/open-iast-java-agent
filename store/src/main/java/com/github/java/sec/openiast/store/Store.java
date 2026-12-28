package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The engine's storage heap: values are pointers to {@link Cell}s, propagation adds one
 * structurally de-duplicated cell, and slices are reconstructed only when asked.
 *
 * <p>Scopes are per thread (matching the base's request-scope model). Within one scope — one
 * request — every value, source and deformation lives in one small pool; a value seen in ten
 * places is one cell referenced ten times, not ten copies. This is the JVM heap's sharing applied
 * to taint, and it is what decouples the engine's cost from how often data was propagated.
 */
public final class Store {

  private static final int DEFAULT_MAX_DEPTH = 4096;

  /**
   * Whether append loops are folded at all. On by default; {@code -Dopeniast.store.foldLoops=false}
   * turns folding off, which is what the byte-for-byte tests use as their reference: the same
   * workload with no fold MUST expand to exactly the same slices.
   */
  private static final boolean FOLD_LOOPS =
      !"false".equals(System.getProperty("openiast.store.foldLoops"));
  private static final int EXPAND_CACHE = 4096;

  /**
   * The most values one scope may track before it stops taking new ones.
   *
   * <p>Bound is the whole point of the store: without it a long request that touches millions of
   * distinct strings (a batch job reading a file under the agent) grows one shape per value and
   * OOMs the application. Measured on a flat workload: ~117 bytes per tracked value, so a million
   * is ~110 MB inside one request — too much for a component that runs in the application's
   * process. This cap is ~31 MB — more than ten times the largest request measured here (20,000
   * distinct values in one test), and low enough that the store is never the memory headline.
   * A mark is an optimisation for the finding pipeline, never a reason to fail the request: once
   * the cap is reached the store stops taking NEW values (one already known keeps updating its
   * shape) and
   * reports the overflow once so an operator can see it. Values already flowing still hit their
   * sinks through the base engine, whose own shadow is bounded separately; only the store's extra
   * structure is ceded, not detection.
   */
  public static final int DEFAULT_MAX_TRACKED_VALUES = 1 << 18;

  private static final ThreadLocal<Scope> CURRENT = new ThreadLocal<Scope>();

  private Store() {
  }

  // ---- scope lifecycle ----

  public static void openScope() {
    CURRENT.set(new Scope());
  }

  public static void closeScope() {
    Scope scope = CURRENT.get();
    if (scope != null) {
      // Release every reference the scope held so the whole cell graph is collectable at once,
      // rather than waiting for the ThreadLocal entry to be replaced. Ids/tables are cleared too,
      // because a reused pooled thread must not see a prior request's shapes.
      scope.pool.clear();
      scope.values.clear();
      scope.marks.clear();
      scope.smallMarks.clear();
      scope.leafIndex.clear();
      scope.cache.clear();
      scope.stats.clear();
      scope.names.clear();
    }
    CURRENT.remove();
  }

  public static boolean hasScope() {
    return CURRENT.get() != null;
  }

  // ---- tagging ----

  /** Mark {@code value} with the source {@code label}; returns its cell (null for an inline mark). */
  public static Cell tag(Object value, String label) {
    if (value == null || label == null) {
      return null;
    }
    Scope scope = requireScope();
    // The inline tier: a short text gets no cell at all — one packed long in its own table.
    // (A value that already has a cell stays in the graph: the tag updates that cell.)
    int length = lengthOf(value);
    Long existingInline = scope.smallMarks.get(value);
    if (existingInline != null) {
      int existingSource = SmallMark.sourceId(existingInline.longValue());
      int newSource = scope.sources.intern(label);
      if (existingSource != newSource) {
        // A second source cannot fit one packed long: promote, then union through the graph.
        promoteSmall(scope, value);
        return internValue(
            scope,
            value,
            new Cell.Builder(scope)
                .lengthOf(value)
                .source(SourceSet.of(existingSource).union(SourceSet.of(newSource))));
      }
      return null; // the same source again: the mark already says so
    }
    int sourceId = scope.sources.intern(label);
    Cell already = scope.marks.get(value);
    if (already != null) {
      // Already in the graph. A tag from the same single source is a no-op (the mark already says
      // so). A different source must UNION into the existing shape — a fresh single-source cell
      // would overwrite the first source, dropping the flow that was already there (measured: a
      // second tag left only the new label, one slice instead of two).
      if (already.op == Op.NONE
          && already.a == null && already.b == null
          && already.sources.size() == 1
          && already.sources.ids()[0] == sourceId) {
        return already;
      }
      if (!already.sources.contains(sourceId)) {
        return internValue(
            scope,
            value,
            new Cell.Builder(scope)
                .lengthOf(value)
                .source(already.sources.union(SourceSet.of(sourceId))));
      }
      return already;
    }
    if (value instanceof CharSequence && already == null) {
      if (length <= SmallMark.MAX_LENGTH && !overCapForInline(scope, value)) {
        scope.smallMarks.put(value, Long.valueOf(SmallMark.pack(sourceId, length)));
        maybeAutoCheckpoint(scope);
        return null;
      }
      // The MID tier: same shape as an inline mark, too long to pack. Look the leaf up first —
      // a hit reuses the shared cell with no candidate, no key, no allocation (the cliff at 17
      // characters was 18 -> 69 ns, exactly the per-tag Cell the old path built and interned
      // away). A miss pays the allocation once, then the index serves every later value of the
      // same (length, source).
      if (length <= MID_MAX_LENGTH) {
        Cell leaf = leafLookup(scope, sourceId, length);
        if (leaf != null && !overCap(scope, value)) {
          bindLeaf(scope, value, leaf);
          maybeAutoCheckpoint(scope);
          return leaf;
        }
      }
    }
    boolean midEligible =
        value instanceof CharSequence && length <= MID_MAX_LENGTH && scope.marks.get(value) == null;
    Cell created =
        internValue(
            scope,
            value,
            new Cell.Builder(scope)
                .lengthOf(value)
                .source(SourceSet.of(sourceId)));
    if (midEligible && created != null) {
      leafRemember(scope, sourceId, length, created);
    }
    return created;
  }

  /**
   * The longest text that may take the leaf fast path.
   *
   * <p>Measured beyond the original 1024 cutoff: distinct objects carrying the same (length,
   * source) still intern to ONE cell (poolCells=1) but each tag built a candidate Cell and
   * interned it away — 30 ns at 2048/4096 chars against ~20 ns when the index serves it. So the
   * long band benefits from the same lookup; it is not "always morphed" as first assumed (a long
   * value that is merely read, logged, or compared is a real shape). 64 KiB is past any text a
   * request tags without turning it into a builder.
   */
  static final int MID_MAX_LENGTH = 64 * 1024;

  /**
   * The most {@code (length, source)} leaf entries one scope keeps in the index.
   *
   * <p>Each entry is a boxed Long plus a map node (~50 B). The count tracks DISTINCT
   * (length, source) pairs, not values — a request with many same-shaped long strings of one
   * length contributes exactly one entry — so the bound is generous in practice and only stops a
   * pathological request (a new length for every value) from growing the table without limit.
   */
  static final int MAX_LEAF_ENTRIES = 1 << 16;

  /**
   * {@code (source, length)} → the interned leaf cell, or null when not seen yet.
   *
   * <p>Only for a value with EXACTLY one source and no tags/structure/children — the same shape a
   * {@link SmallMark} has, just too long to pack into a long. The length goes in the high 32 bits
   * and the source id in the low 32, so two values collide only when both match, and then they
   * intern to the same cell by definition.
   */
  private static Cell leafLookup(Scope scope, int sourceId, int length) {
    return scope.leafIndex.get(((long) length << 32) | (sourceId & 0xFFFFFFFFL));
  }

  private static void leafRemember(Scope scope, int sourceId, int length, Cell cell) {
    // Past the bound the index stops taking new shapes: later tags of a NEW (length, source) fall
    // back to the ordinary intern path, which is correct (just slower) — the index is an
    // optimisation, never the source of truth.
    if (scope.leafIndex.size() >= MAX_LEAF_ENTRIES) {
      return;
    }
    scope.leafIndex.put(((long) length << 32) | (sourceId & 0xFFFFFFFFL), cell);
  }

  /** Binds an already-interned leaf cell to {@code value} (the reuse path's bookkeeping). */
  private static void bindLeaf(Scope scope, Object value, Cell cell) {
    scope.stats.cellsCreated++;
    Cell previous = scope.marks.put(value, cell);
    if (previous != null && previous != cell && previous.rooted) {
      previous.rooted = false;
      scope.rootCount--;
    }
    // Every binding takes a root reference, even when the cell is SHARED by another value: the
    // mid-tier index hands one leaf to every value of the same (length, source), and the old
    // "retain only the first root" guard left N values sharing one +1 while each of them could
    // release through `previous`. Measured: 200 mid-tier values produced 3 roots instead of 200,
    // and the pool's live counter drifted negative on a loop whose parts are mid-tier values.
    if (!cell.rooted) {
      cell.rooted = true;
      scope.rootCount++;
    }
    scope.pool.retainRoot(cell, previous == cell ? null : previous);
  }

  /** The cap applies to the two tiers together: one tracked value is one entry either way. */
  private static boolean overCapForInline(Scope scope, Object value) {
    if (scope.maxValues <= 0) {
      return false;
    }
    int tracked = scope.marks.size() + scope.smallMarks.size();
    if (tracked < scope.maxValues) {
      return false;
    }
    if (scope.smallMarks.get(value) != null || scope.marks.get(value) != null) {
      return false;
    }
    if (!scope.overflowed) {
      scope.overflowed = true;
      System.err.println(
          "[open-iast-store] scope reached " + scope.maxValues
              + " tracked values; new values are not tracked for the rest of this request");
    }
    return true;
  }

  /** Union another cell's sources into {@code value}; returns its merged cell. */
  public static Cell union(Object value, Cell other) {
    if (value == null || other == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell current = scope.marks.get(value);
    SourceSet merged =
        current == null ? other.sources : current.sources.union(other.sources);
    if (current != null && merged == current.sources) {
      scope.stats.unionNoops++;
      return current;
    }
    Cell.Builder builder =
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(merged)
            .op(Op.keep())
            .child(current);
    return internValue(scope, value, builder);
  }

  // ---- deformations ----
  //
  // Every deformation takes the derived RESULT value plus the inputs it came from, and attaches a
  // new cell to the result. The result cell references the input cells, so expansion replays the
  // chain; nothing is copied. `other` is the second input cell when the op needs it (append/insert/
  // replace/format/overwrite), otherwise null.

  /** {@code result = old + appended}: the appended source's ranges shift right by {@code offset}. */
  public static Cell append(Object oldValue, Object result, Object appended, int offset) {
    Cell old = cellOf(oldValue);
    Cell part = cellOf(appended);
    // The append loop is the single most common long-chain shape: sb.append(param).toString()
    // repeated. Collapse it to one REPEAT node instead of one ACC-append node per iteration.
    Cell collapsed = FOLD_LOOPS ? tryLoopFold(oldValue, result, old, part, offset) : null;
    if (collapsed != null) {
      return collapsed;
    }
    // A decline is the shape whose memory grows with a repeating operation: an APPEND at the end
    // of a chain that has already been appended to (old is APPEND or REPEAT), yet did not fold.
    // That is exactly the alternating loop (`p1,p2,p1,p2...`) and the loop whose part changes —
    // both keep one cell per step, which an operator must be able to see.
    if (old != null
        && part != null
        && offset == old.length
        && (old.op.kind == OpKind.APPEND || old.op.kind == OpKind.REPEAT)) {
      Scope scope = CURRENT.get();
      if (scope != null) {
        scope.stats.appendLoopsDeclined++;
      }
    }
    return op(result, Op.append(offset), old, part);
  }

  /** Same length, sources and tags — one parameter carried by a different String object. */
  private static boolean samePartShape(Cell x, Cell y) {
    return x == y
        || (x != null && y != null && x.length == y.length
            && x.sources.equals(y.sources) && x.tags.equals(y.tags));
  }

  /**
   * Drops the root of a REPEAT cell the new node has just superseded.
   *
   * <p>Safe by construction, not by policy: {@code tryRepeat} builds the new cell with
   * {@code child(old.a)}, so {@code old} (the previous loop step) is not referenced by anything
   * the final value can reach. Its root in {@code marks} exists only because the append path
   * records every result; the application rebound itself to the new result on the same line. A
   * value the application still holds by some OTHER reference is unaffected — this drops the
   * store's root, not the object.
   *
   * <p>It does not touch field/element shapes (an object rebuild is not an append loop), and it
   * only ever acts on the value whose own cell is still the one it is replacing.
   */
  /**
   * Drops a superseded node's ROOT without touching the pool's refcounts.
   *
   * <p>Used by the cycle fold: the replacement REPEAT has just retained the superseded node's
   * children, and decrementing the superseded node's own count here released those children into a
   * negative live counter (measured cells=-65 on a 20-step loop, -4965 at 1000 steps). The node is
   * unreachable from the final value (the new node children the unit and the prefix), so the
   * request's checkpoint reclaims it. A whole-cycle loop therefore keeps one superseded node per
   * cycle it folded, not one per iteration — bounded by the cycle count, and reclaimed at close.
   */
  private static void unrootOnly(Object value, Cell cell) {
    if (value == null || cell == null) {
      return;
    }
    Scope scope = CURRENT.get();
    if (scope == null || scope.marks.get(value) != cell || !cell.rooted) {
      return;
    }
    // Two things at once: keep the MARKS entry (cellOf resolves this step on the next iteration,
    // which is what lets the cycle detector see a continuous chain), but drop the INDEX entry so
    // the cell stops counting as live. A 1000-step loop without the index drop held 1003
    // intermediate REPEATs; with it, it stays at a handful.
    cell.rooted = false;
    scope.rootCount--;
    scope.pool.drop(cell);
  }

  private static void releaseSupersededRoot(Object value, Cell cell) {
    if (value == null || cell == null) {
      return;
    }
    Scope scope = CURRENT.get();
    if (scope == null || scope.marks.get(value) != cell || !cell.rooted) {
      return;
    }
    // Order matters: the caller must have interned (and thus retained) the replacement node's
    // children BEFORE this runs, or the old node's children lose a count they were never
    // re-acquired at, and the pool's live counter goes negative (measured cells=-65 when the
    // release ran before the intern). Every call site now releases AFTER internValue.
    scope.marks.remove(value);
    cell.rooted = false;
    scope.rootCount--;
    scope.pool.unrefRoot(cell);
  }

  /**
   * The one entry for append-loop folding, period 1..3.
   *
   * <p>Maintains the recent-part ring (always, so every append contributes exactly once), then:
   * an already-folded cycle is extended when the part is the cycle's next step; otherwise a first
   * full cycle is folded; otherwise a single-part loop folds as before.
   */
  private static Cell tryLoopFold(
      Object oldValue, Object result, Cell old, Cell part, int offset) {
    if (part == null || part.length <= 0 || offset != (old == null ? 0 : old.length)) {
      forgetRing();
      return null;
    }
    // Already folded into a whole-cycle REPEAT: extend it if this part is the next step.
    // A whole-cycle REPEAT has b = the unit, which is always an APPEND chain (one append per
    // cycle step). A single-part REPEAT has b = the part itself, a KEEP leaf. Testing "is b an
    // APPEND" is what tells the two forms apart — testing "does b have a child" fails for a
    // one-STEP unit whose first append has no predecessor.
    if (old != null
        && old.op.kind == OpKind.REPEAT
        && old.b != null
        && old.b.op.kind == OpKind.APPEND) {
      Cell extended = extendCycle(oldValue, result, old, part);
      if (extended != null) {
        recordPart(oldValue, result, part);
        return extended;
      }
    }
    int period = recordPart(oldValue, result, part);
    if (period >= 2) {
      Cell folded = foldCycle(oldValue, result, old, period);
      if (folded != null) {
        return folded;
      }
    }
    return tryRepeat(oldValue, result, old, part, offset);
  }

  /** Drops the recent-part window: the chain broke, so the next append starts a fresh one. */
  private static void forgetRing() {
    Scope scope = CURRENT.get();
    if (scope != null) {
      scope.recentCount = 0;
      scope.ringChain = null;
    }
  }

  /**
   * Records {@code part} and answers the cycle period its tail now shows (0 when none).
   *
   * <p>Continuity is "this append's oldValue IS the previous append's result" — what a loop does
   * ({@code acc = r}). Parts are compared by SHAPE (length + sources + tags), not identity: the
   * two Strings a loop appends are usually different objects carrying the same parameter's flow.
   */
  private static int recordPart(Object oldValue, Object result, Cell part) {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return 0;
    }
    if (scope.ringChain != oldValue) {
      scope.recentCount = 0;
    }
    scope.ringChain = result;
    Cell[] ring = scope.recentParts;
    int n = scope.recentCount;
    if (n < ring.length) {
      ring[n++] = part;
    } else {
      System.arraycopy(ring, 1, ring, 0, ring.length - 1);
      ring[ring.length - 1] = part;
    }
    scope.recentCount = n;
    if (n < 4) {
      return 0;
    }
    for (int k = 2; k <= 3; k++) {
      int twice = 2 * k;
      if (n < twice) {
        continue;
      }
      boolean same = true;
      for (int i = 0; i < k; i++) {
        if (!samePartShape(ring[n - twice + i], ring[n - k + i])) {
          same = false;
          break;
        }
      }
      if (same) {
        return k;
      }
    }
    return 0;
  }

  /**
   * Folds the first full cycle into {@code REPEAT(periodLen, 2*period/period, 0)}: child a is the
   * cycle unit (k parts rebuilt from zero), child b is null, p3 is 0 (whole-cycle form).
   *
   * <p>The unit is built through {@code pool.intern} directly, NOT {@code internValue}: it is an
   * intermediate shape of the graph, not a value the request holds, so it must not become a root
   * or appear in {@code marks}. Every later tag of the cycle's next step grows the same REPEAT's
   * count, so the loop costs a handful of nodes however long it runs.
   */
  private static Cell foldCycle(Object oldValue, Object result, Cell old, int period) {
    Scope scope = requireScope();
    Cell[] ring = scope.recentParts;
    int n = scope.recentCount;
    if (n < 2 * period || old == null) {
      return null;
    }
    // Rebuild ONE cycle (the last `period` parts, oldest first) as a standalone unit from 0.
    // Every step is an APPEND over the previous one, INCLUDING the first: a zero-length seed cell
    // keeps the chain uniform, so `stepsOf` counts the cycle's steps correctly (a null first
    // predecessor made it report 1 step for a two-step cycle, and the cycle never extended).
    Cell unit = scope.pool.intern(
        new Cell.Builder(scope).length(0).source(SourceSet.EMPTY).tags(TagSet.EMPTY)
            .op(Op.NONE).build());
    int base = n - period;
    for (int i = 0; i < period; i++) {
      Cell step = ring[base + i];
      if (step == null || step.a != null || step.b != null) {
        return null;
      }
      Cell.Builder b = new Cell.Builder(scope)
          .length(unit.length + step.length)
          .source(unit.sources.union(step.sources))
          .tags(unit.tags.union(step.tags))
          .op(Op.append(unit.length))
          .child(unit)
          .b(step);
      unit = scope.pool.intern(b.build());
    }
    if (unit == null || unit.length <= 0 || old.length < unit.length) {
      return null;
    }
    // The prefix is whatever does not tile with cycles: {@code valueLen % unitLen}. (Walking a
    // few appends back from the tail is wrong — on a thousands-step loop it lands inside the
    // repetitions, and the prefix came out ~the whole value: measured REPEAT(5,10,2492) on a
    // 2502-char chain where p3 should have been 2.)
    int prefixLen = lengthOf(result) % unit.length;
    if (prefixLen >= old.length) {
      return null;
    }
    // The prefix CELL: walk the chain back while its length exceeds prefixLen.
    Cell walk = old;
    while (walk != null && walk.length > prefixLen) {
      if (walk.op.kind != OpKind.APPEND) {
        return null;
      }
      walk = walk.a;
    }
    if (walk == null || walk.length != prefixLen) {
      return null;
    }
    // prefixLen was computed above from the value's length modulo one cycle.
    // child a is the PREFIX (the walk above landed on the cell the cycle started from), child b
    // is ONE cycle. With p3 = prefixLen the expander maps [0,prefix) onto a and the rest modulo
    // the period onto b — the same coordinates the uncompressed chain would use.
    scope.stats.appendLoopsFolded++;
    Cell folded =
        internValue(scope, result,
            new Cell.Builder(scope)
                .lengthOf(result)
                .source(old.sources)
                .tags(old.tags)
                // p2 = everything the repeated span covers = the RESULT's length minus the prefix.
                // (old.length was one part short: `old` is the chain the new part is appended to,
                // not the result, so the first fold under-covered by exactly one part and every
                // slice after the prefix came out shifted.)
                .op(Op.repeat(unit.length, lengthOf(result) - prefixLen, prefixLen))
                .child(walk)
                .b(unit));
    unrootOnly(oldValue, old);
    return folded;
  }

  /**
   * Extends a whole-cycle REPEAT by one step, or null when the part is not the next step.
   *
   * <p>The cycle position is {@code count % period}: the unit is a chain of APPENDs whose first
   * step ends at its own length, so step {@code i} (0-based) is the i-th append's {@code b}.
   */
  private static Cell extendCycle(Object oldValue, Object result, Cell old, Cell part) {
    int period = Math.max(1, old.op.p1);
    int count = Math.max(0, old.op.p2);
    int prefix = Math.max(0, old.op.p3);
    Cell unit = old.b;
    if (unit == null || period <= 0) {
      return null;
    }
    // The next part is the cycle step at position `partsAppended % steps`. `steps` comes from the
    // p2 is the character length the repeated span already covers (prefix excluded), so the next
    // part starts at offset `count % period` inside the unit. The step that ends there is the one
    // the next append continues — derived from the unit's own step offsets, not "parts % steps"
    // (that lost the position whenever the prefix left the cycle mid-way, the alternating case).
    if (stepsOf(unit) <= 0) {
      return null;
    }
    Cell step = stepAtOffset(unit, count % period);
    if (step == null || !samePartShape(step, part)) {
      return null;
    }
    releaseSupersededRoot(oldValue, old);
    Scope scope = requireScope();
    scope.stats.appendLoopsFolded++;
    scope.stats.repeatedCellsSaved++;
    return internValue(scope, result,
        new Cell.Builder(scope)
            .lengthOf(result)
            .source(old.sources)
            .tags(old.tags)
            .op(Op.repeat(period, old.length + part.length - prefix, prefix))
            .child(old.a)
            .b(unit));
  }

  /**
   * How many appends a unit chain is built from (unit = seed + part0 + part1 + …).
   *
   * <p>The unit starts with a zero-length KEEP seed (so every step is a uniform APPEND), and the
   * seed contributes no part: the count is the number of APPEND steps above it.
   */
  private static int stepsOf(Cell unit) {
    int steps = 0;
    Cell current = unit;
    while (current != null && current.op.kind == OpKind.APPEND) {
      steps++;
      current = current.a;
    }
    return steps;
  }

  /**
   * The unit's step that ENDS at {@code offset} in the unit's own coordinates — the step the next
   * append continues.
   *
   * <p>The unit is left-nested: its tail step ends at the unit's full length, each earlier step
   * ends one part-length sooner. Walking from the tail subtracting each part length lands on the
   * step whose {@code [start,end)} window contains {@code offset}.
   */
  /**
   * The part the unit appends at {@code offset} in its own coordinates — the step the next append
   * continues.
   *
   * <p>The unit is "seed + part0 + part1 + … + partN" left-nested, so step S covers
   * {@code [S.length - S.part.length, S.length)}. {@code offset} is where the NEXT part starts, so:
   *
   * <ul>
   *   <li>{@code offset} equals a step's START → that step is the next part (it is where a cycle
   *       boundary lands; returning S's successor here was the bug that refused every extension
   *       whose covered length ended exactly on a cycle boundary);
   *   <li>{@code offset} falls strictly INSIDE a step (the prefix cut into a part) → the next part
   *       is S's successor, wrapping to step 0 at the unit's end.
   * </ul>
   */
  private static Cell stepAtOffset(Cell unit, int offset) {
    Cell current = unit;
    while (current != null && current.op.kind == OpKind.APPEND) {
      Cell part = current.b;
      int partLen = part == null ? 0 : part.length;
      int start = current.length - partLen;
      if (offset == start) {
        return part;                       // starts exactly at this step
      }
      if (offset > start && offset < current.length) {
        Cell next = nextStepAfter(unit, current);
        return next != null ? next.b : firstStep(unit).b;  // inside a step: continue at the next
      }
      current = current.a;
    }
    // offset == unit.length: the next cycle starts at step 0.
    if (offset == (unit == null ? 0 : unit.length)) {
      return firstStep(unit).b;
    }
    return null;
  }

  /** The step whose {@code a} is {@code before}, i.e. the step right after it toward the tail. */
  private static Cell nextStepAfter(Cell unit, Cell before) {
    Cell current = unit;
    while (current != null && current.op.kind == OpKind.APPEND) {
      if (current.a == before) {
        return current;
      }
      current = current.a;
    }
    return null;
  }

  /** The unit's first step (the one whose predecessor is the seed). */
  private static Cell firstStep(Cell unit) {
    Cell first = null;
    Cell current = unit;
    while (current != null && current.op.kind == OpKind.APPEND) {
      first = current;
      current = current.a;
    }
    return first;
  }

  /**
   * Collapses {@code acc + part} when the immediately preceding append used the SAME part cell at
   * exactly {@code acc.length}: the chain is a repetition of one part over a stable prefix.
   *
   * <p>Returns null when the shape does not qualify (first append after a non-append, a different
   * part, an offset that is not the current length), so the caller falls back to the ordinary
   * APPEND. The resulting cell has op {@code REPEAT(partLen, count, prefixLen)} with the
   * <em>first</em> pre-repetition prefix as child a and one copy of the part as child b; expansion
   * replays that shape into exactly the slices the uncompressed chain would produce.
   */
  private static Cell tryRepeat(
      Object oldValue, Object result, Cell old, Cell part, int offset) {
    if (old == null || part == null || offset != old.length) {
      return null;
    }
    if (part.length <= 0 || old.length < offset) {
      return null;
    }
    int partLen = part.length;
    // The previous node must already be an append (or a repeat) of the same part onto this chain.
    if (!(old.op.kind == OpKind.APPEND || old.op.kind == OpKind.REPEAT)) {
      return null;
    }
    if (old.op.kind == OpKind.REPEAT) {
      // Old is prefix + part*count. The next part must equal b, at offset == its length.
      if (old.b != part || old.op.p1 != partLen) {
        return null;
      }
      // The new REPEAT's child a is old.a, NOT old itself: once it exists, the old REPEAT is
      // unreachable from the final value — it is a superseded intermediate step of the loop.
      // Its root is the only thing keeping it alive, and the application has already rebound its
      // own reference to the new result (that is what "a loop" means). Letting it go is what turns
      // 1000 live REPEAT cells into one; without it a checkpoint reclaimed exactly 1 of 1001.
      // Keep the current REPEAT cell as the chain state and just bump the count; the result value
      // is a NEW identity, so the shape must be re-interned under it. Intern BEFORE releasing the
      // superseded node: the new node retains the unit and the prefix, and releasing first takes a
      // count the children were never re-acquired at (measured cells=-65).
      int count = old.op.p2 + 1;
      int prefix = old.op.p3;
      Scope scope = requireScope();
      scope.stats.appendLoopsFolded++;
      scope.stats.repeatedCellsSaved++;
      Cell extended = internValue(scope, result,
          new Cell.Builder(scope)
              .lengthOf(result)
              .source(old.sources)
              .tags(old.tags)
              // p2 is the covered character length for BOTH forms (see the expander): the
              // extended loop's covered span is the result minus the prefix.
              .op(Op.repeat(partLen, lengthOf(result) - prefix, prefix))
              .child(old.a)
              .b(part));
      releaseSupersededRoot(oldValue, old);
      return extended;
    }
    // Old is prefix + one part: a plain APPEND whose own b is this same part, placed at the tail.
    // The offset to check is `old.length - part.length`, NOT `old.a.length`: when the prefix was
    // never marked (`old.a == null`) the append offset is still the real prefix length (measured:
    // "H" + "P" is APPEND(offset=1, a=null) — comparing against aLen=0 refused to fold every
    // un-tagged-prefix loop, the common shape of `String s = ""; s += param`).
    if (old.b != part || old.op.p1 != old.length - part.length) {
      return null;
    }
    int prefix = old.length - part.length;
    Scope scope = requireScope();
    scope.stats.appendLoopsFolded++;
    return internValue(scope, result,
        new Cell.Builder(scope)
            .lengthOf(result)
            .source(old.sources)
            .tags(old.tags)
            .op(Op.repeat(partLen, lengthOf(result) - prefix, prefix))
            .child(old.a)
            .b(part));
  }

  public static Cell subset(Object source, Object result, int from, int to) {
    return op(result, Op.subset(from, to), cellOf(source), null);
  }

  public static Cell insert(Object source, Object result, int position, int length, Object inserted) {
    return op(result, Op.insert(position, length), cellOf(source), cellOf(inserted));
  }

  public static Cell delete(Object source, Object result, int from, int to) {
    return op(result, Op.delete(from, to), cellOf(source), null);
  }

  public static Cell replace(
      Object source, Object result, int from, int to, int newLength, Object inserted) {
    return op(result, Op.replace(from, to, newLength), cellOf(source), cellOf(inserted));
  }

  public static Cell trim(Object source, Object result, int left, int right) {
    return op(result, Op.trim(left, right), cellOf(source), null);
  }

  public static Cell caseChange(Object source, Object result) {
    return op(result, Op.caseChange(), cellOf(source), null);
  }

  public static Cell format(Object result, Object... parts) {
    return op(result, Op.format(), lastCell(parts), null);
  }

  public static Cell overwrite(Object source, Object result, int position, int length, Object replacement) {
    return op(result, Op.overwrite(position, length), cellOf(source), cellOf(replacement));
  }

  public static Cell decode(Object source, Object result) {
    return op(result, Op.decode(), cellOf(source), null);
  }

  /**
   * Split pieces: each piece inherits the parent's sources whole, so a payload in any piece stays
   * tainted. The pieces are not attached here; call {@link #pieceOf} after assigning the value.
   */
  public static Cell[] splitPieces(Object parent, int[] pieceLengths) {
    if (parent == null || pieceLengths == null) {
      return new Cell[0];
    }
    Scope scope = requireScope();
    Cell base = cellOf(parent);
    Cell[] out = new Cell[pieceLengths.length];
    for (int i = 0; i < pieceLengths.length; i++) {
      Cell piece =
          new Cell.Builder(scope)
              .length(pieceLengths[i])
              .source(base == null ? SourceSet.EMPTY : base.sources)
              .op(Op.split())
              .child(base)
              .build();
      out[i] = scope.pool.intern(piece);
      if (out[i] != piece) {
        scope.stats.interningHits++;
      }
      scope.stats.cellsInterned++;
    }
    return out;
  }

  /** Attach an already-built piece cell to its value (the piece's text). */
  public static Cell attach(Object value, Cell cell) {
    if (value == null || cell == null) {
      return null;
    }
    Scope scope = requireScope();
    if (overCap(scope, value)) {
      return cell;
    }
    scope.marks.put(value, cell);
    return cell;
  }

  /** Attach a derived cell to {@code value}; its sources are the union of the inputs'. */
  public static Cell op(Object value, Op op, Cell a, Cell b) {
    if (value == null || op == null) {
      return null;
    }
    Scope scope = requireScope();
    SourceSet base = a == null ? SourceSet.EMPTY : a.sources;
    SourceSet sources = b == null ? base : base.union(b.sources);
    Cell.Builder builder =
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(sources)
            .op(op)
            .child(a)
            .b(b);
    return internDerived(scope, value, builder);
  }

  // ---- queries ----

  /** Intern a source label and return its ref (root or the stored derivation). */
  public static SourceRef sourceRef(String label) {
    Scope scope = requireScope();
    return scope.sources.ref(label);
  }

  /** Record a derived source: {@code label} came from {@code parent} via {@code via}. */
  public static SourceRef derive(String label, SourceRef parent, String via) {
    Scope scope = requireScope();
    return scope.sources.derive(label, parent, via);
  }

  /** The source lineage of {@code value}: root inputs first, derived forms last. */
  public static List<String> lineages(Object value) {
    Scope inlineScope = CURRENT.get();
    if (inlineScope != null && value != null) {
      Long mark = inlineScope.smallMarks.get(value);
      if (mark != null) {
        List<String> out = new ArrayList<String>(1);
        SourceRef ref = inlineScope.sources.ref(SmallMark.sourceId(mark.longValue()));
        out.addAll(ref == null ? new ArrayList<String>() : ref.lineage());
        return out;
      }
    }
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<String>();
    }
    List<String> out = new ArrayList<String>();
    for (int id : cell.sources.ids()) {
      SourceRef ref = scope.sources.ref(id);
      out.addAll(ref == null ? new ArrayList<String>() : ref.lineage());
    }
    return out;
  }

  // ---- graph GC ----

  /** Retain a root for {@code value} (it was bound earlier by tag/op). */
  public static void retain(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell != null && !cell.rooted) {
      cell.rooted = true;
      scope.rootCount++;
      scope.pool.retainRoot(cell, null);
    }
  }

  /**
   * Drop the root binding for {@code value} and release it if nothing else references it.
   *
   * <p>Roots are identity-keyed (two equal strings from two parameters are distinct data), so this
   * only releases when handed the same object that was tagged. To keep a caller who only has an
   * equal-but-different instance from silently leaking a root, pass the original object, or call
   * {@link #releaseScopeRoots()} at a natural boundary (a request's end already does this via
   * {@code closeScope}). This is the honest contract: identity is what the engine keys on.
   */
  public static void release(Object value) {
    Scope scope = CURRENT.get();
    if (scope == null || value == null) {
      return;
    }
    scope.smallMarks.remove(value);
    Cell previous = scope.marks.remove(value);
    if (previous != null && previous.rooted) {
      previous.rooted = false;
      scope.rootCount--;
      scope.pool.unrefRoot(previous);
    }
  }

  /** Drop every root binding in this scope (a checkpoint then reclaims what is unreachable). */
  public static void releaseScopeRoots() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return;
    }
    // Every marked cell that is still a root drops its reference; the table itself is cleared so
    // nothing keeps a shape alive afterwards.
    final Object[] toUnref = new Object[1];
    scope.marks.forEach(
        (key, cell) -> {
          if (cell != null && cell.rooted) {
            cell.rooted = false;
            scope.pool.unrefRoot(cell);
          }
        });
    scope.rootCount = 0;
    scope.marks.clear();
    scope.smallMarks.clear();
    scope.leafIndex.clear();
  }

  /** Set the graph budget: a checkpoint runs automatically once tracked cells exceed
   *  {@code maxNodes} (0 disables it). */
  public static void setCheckpointPolicy(int maxNodes) {
    Scope scope = requireScope();
    scope.maxNodes = maxNodes > 0 ? maxNodes : 0;
  }

  /**
   * Set the most values the current scope tracks before new identities are refused.
   *
   * <p>Default {@link #DEFAULT_MAX_TRACKED_VALUES}; a deployment tunes it with
   * {@code store.maxTrackedValues}. 0 or a negative number keeps the default (an unbounded store
   * is never a safe setting for a component that runs inside the application's request).
   *
   * @param maxValues the cap, or 0/negative for the default
   * @since 0.1.0
   */
  public static void setValueCap(int maxValues) {
    Scope scope = requireScope();
    scope.maxValues = maxValues > 0 ? maxValues : DEFAULT_MAX_TRACKED_VALUES;
  }

  /** Run a checkpoint now: collect cells the roots no longer reach and that are older than the
   *  given epoch. Roots only are passed so the mark starts from live values. */
  public static int checkpoint() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return 0;
    }
    // A weak key whose text the application dropped is no longer a root source of liveness: drop
    // it before the mark, so the cell graph it pointed at is reclaimed with its own dead entry.
    scope.marks.sweepClearedWeakKeys();
    scope.smallMarks.sweepClearedWeakKeys();
    return scope.pool.checkpoint(scope.marks);
  }

  /** Advance the generation; subsequent cells are younger than this epoch. */
  public static void advanceEpoch() {
    Scope scope = requireScope();
    scope.pool.advanceEpoch();
  }

  /** Graph size/observability for the current scope. */
  public static GraphStats graphStats() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return new GraphStats(0, 0, 0, 0, 0);
    }
    // Inline marks are tracked shapes too: they are a value with a source over a span. Counting
    // them here is what makes the operator's number and the tests' expectations tier-agnostic.
    int inlineCount = scope.smallMarks.size();
    int cells = scope.pool.size() + inlineCount;
    return new GraphStats(
        cells, scope.pool.indexed() + inlineCount,
        scope.rootCount + inlineCount, scope.pool.currentEpoch(),
        Math.max(scope.stats.maxCells, cells));
  }

  // ---- query / traversal (no expansion) ----

  /** Whether {@code value} has any source whose label starts with {@code prefix} (bitset-level). */
  public static boolean hasSourcePrefix(Object value, String prefix) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null) {
      Long mark = scope.smallMarks.get(value);
      if (mark != null) {
        String label = scope.sources.label(SmallMark.sourceId(mark.longValue()));
        return prefix != null && label != null && label.startsWith(prefix);
      }
    }
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null || prefix == null) {
      return false;
    }
    for (int id : cell.sources.ids()) {
      String label = scope.sources.label(id);
      if (label != null && label.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  /** Number of distinct sources on {@code value}. */
  public static int sourceCount(Object value) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null && scope.smallMarks.get(value) != null) {
      return 1;
    }
    Cell cell = cellOf(value);
    return cell == null ? 0 : cell.sources.size();
  }

  /** Number of tags on {@code value}. */
  public static int tagCount(Object value) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null && scope.smallMarks.get(value) != null) {
      return 0; // the inline tier is exactly "one source, no tags"
    }
    Cell cell = cellOf(value);
    return cell == null ? 0 : cell.tags.size();
  }

  /** Field names of an object shape (empty for a string/source value). */
  public static List<String> fieldNames(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = cellOf(value);
    return cell == null || scope == null ? new ArrayList<String>() : namesOf(scope, cell.fieldTable);
  }

  /** Element keys of a container shape (empty for a non-container). */
  public static List<String> elementKeys(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = cellOf(value);
    return cell == null || scope == null ? new ArrayList<String>() : namesOf(scope, cell.elementTable);
  }

  /** The shape of {@code value} as a tree: no slices are computed. */
  public static GraphDescription describe(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new GraphDescription(0, 0, new ArrayList<String>(), new ArrayList<String>(),
          new ArrayList<String>(), new ArrayList<String>());
    }
    return new GraphDescription(
        cell.length, depth(cell, 0),
        namesOf(scope, cell.fieldTable),
        namesOf(scope, cell.elementTable),
        cell.labels(scope.sources),
        Provenance.of(cell, scope.sources, 64).isEmpty()
            ? new ArrayList<String>()
            : java.util.Collections.<String>emptyList());
  }

  private static int depth(Cell cell, int depth) {
    if (cell == null || depth > 256) {
      return depth;
    }
    int d = depth;
    if (cell.a != null) {
      d = Math.max(d, depth(cell.a, depth + 1));
    }
    if (cell.b != null) {
      d = Math.max(d, depth(cell.b, depth + 1));
    }
    for (int i = 0; i < cell.fieldTable.size(); i++) {
      d = Math.max(d, depth(cell.fieldTable.childAt(i), depth + 1));
    }
    for (int i = 0; i < cell.elementTable.size(); i++) {
      d = Math.max(d, depth(cell.elementTable.childAt(i), depth + 1));
    }
    return d;
  }

  // ---- sub-tree access: the exact shape a sink cares about ----

  /** The shape of {@code value}'s field {@code name}; expand it directly for that field's slices. */
  public static Cell subtreeField(Object value, String name) {
    Cell cell = cellOf(value);
    return cell == null || name == null ? null : cell.fieldTable.get(requireScope().names.intern(name));
  }

  /** The shape of {@code value}'s element {@code key}. */
  public static Cell subtreeElement(Object value, String key) {
    Cell cell = cellOf(value);
    return cell == null || key == null ? null : cell.elementTable.get(requireScope().names.intern(key));
  }

  /** Expand a cell directly (bypassing the value map), for sub-tree sinks. */
  public static List<Range> rangesOf(Cell cell) {
    Scope scope = requireScope();
    return expand(scope, cell);
  }

  // ---- merge two shapes into a new one ----

  /**
   * A new shape whose sources and tags are the union of {@code a} and {@code b}, with a {@code
   * Union} op tying the two child trees together. Expansion emits the slices of both children.
   * This is how {@code map.putAll}, {@code merge(dto)} and "two values into one" are modelled
   * without copying either tree.
   */
  public static Cell unionCells(Object result, Cell a, Cell b) {
    if (result == null) {
      return null;
    }
    Scope scope = requireScope();
    if (overCap(scope, result)) {
      return scope.marks.get(result);
    }
    SourceSet sources = a == null ? SourceSet.EMPTY : a.sources;
    TagSet tags = a == null ? TagSet.EMPTY : a.tags;
    if (b != null) {
      sources = sources.union(b.sources);
      tags = tags.union(b.tags);
    }
    Cell cell =
        scope.pool.intern(
            new Cell.Builder(scope)
                .lengthOf(result)
                .source(sources)
                .tags(tags)
                .op(Op.union())
                .child(a)
                .b(b)
                .build());
    scope.stats.cellsCreated++;
    scope.stats.maxCells = Math.max(scope.stats.maxCells, scope.pool.indexed());
    Cell previous = scope.marks.put(result, cell);
    if (previous != null && previous != cell && previous.rooted) {
      previous.rooted = false;
      cell.rooted = true;
      scope.pool.retainRoot(cell, previous);
    }
    maybeAutoCheckpoint(scope);
    return cell;
  }

  /** The logical reference count of {@code value}'s cell (a diagnostic; 0 = collectable). */
  public static int refCountOf(Object value) {
    Cell cell = cellOf(value);
    return cell == null ? 0 : cell.refCount;
  }

  /** The deformation history of {@code value}, oldest input first. */
  public static List<Provenance.Step> provenance(Object value) {
    Scope scope = CURRENT.get();
    if (scope == null || value == null) {
      return new ArrayList<Provenance.Step>();
    }
    Long mark = scope.smallMarks.get(value);
    if (mark != null) {
      // An inline mark is one source over the whole text: the same one-step path a tagged cell
      // reports, without paying for the cell.
      List<Provenance.Step> out = new ArrayList<Provenance.Step>(1);
      String label = scope.sources.label(SmallMark.sourceId(mark.longValue()));
      List<String> labels = new ArrayList<String>(1);
      if (label != null) {
        labels.add(label);
      }
      out.add(new Provenance.Step(0, OpKind.KEEP,
          Provenance.detailFor(Op.NONE), labels));
      return out;
    }
    Cell cell = scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<Provenance.Step>();
    }
    return Provenance.of(cell, scope.sources, 256);
  }

  public static Cell cellOf(Object value) {
    Scope scope = CURRENT.get();
    if (scope == null || value == null) {
      return null;
    }
    Cell cell = scope.marks.get(value);
    if (cell != null) {
      return cell;
    }
    return promoteSmall(scope, value);
  }

  /**
   * Promote an inline mark to a real cell (the value now has a shape a consumer needs: a
   * deformation reads it as a child, a sink expands it, a field/shape query touches it).
   *
   * <p>The inline mark records exactly what a one-source tag cell would: one source over the whole
   * text. The promoted cell is the same shape, so every later read agrees with the cheap tier.
   */
  private static Cell promoteSmall(Scope scope, Object value) {
    Long mark = scope.smallMarks.remove(value);
    if (mark == null) {
      return null;
    }
    Cell cell =
        internValue(
            scope,
            value,
            new Cell.Builder(scope)
                .lengthOf(value)
                .source(SourceSet.of(SmallMark.sourceId(mark.longValue()))));
    return cell;
  }

  public static boolean isTainted(Object value) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null && scope.smallMarks.get(value) != null) {
      return true;
    }
    Cell cell = cellOf(value);
    return cell != null && cell.isTainted();
  }

  public static List<String> sources(Object value) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null) {
      Long mark = scope.smallMarks.get(value);
      if (mark != null) {
        List<String> out = new ArrayList<String>(1);
        String label = scope.sources.label(SmallMark.sourceId(mark.longValue()));
        if (label != null) {
          out.add(label);
        }
        return out;
      }
    }
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    return cell == null ? new ArrayList<String>() : cell.labels(scope.sources);
  }

  /** Expanded, merged, capped slices of {@code value}; cached per cell. */
  public static List<Range> ranges(Object value) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null) {
      Long mark = scope.smallMarks.get(value);
      if (mark != null) {
        // Same object on every call: callers compare identity (a cache hit is the same list).
        Cell promoted = promoteSmall(scope, value);
        scope.stats.expansions++;
        return expand(scope, promoted);
      }
    }
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<Range>();
    }
    return expand(scope, cell);
  }

  // ---- logical value (L4) ----

  /**
   * The logical data identity for {@code value}, interning one per unique source+tag set so N
   * objects carrying the same logical datum share one row. The value's current cell adopts it.
   */
  public static TaintValue valueOf(Object value, String name) {
    if (value == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell cell = cellOf(value);   // promotes an inline mark: a logical value is bound to a cell
    if (cell == null) {
      return null;
    }
    TaintValue v = scope.values.intern(name, cell.sources, cell.tags);
    scope.stats.valueInterns++;
    cell.logicalValue = v;
    return v;
  }

  /** The logical value attached to {@code value}, or null. */
  public static TaintValue value(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    return cell == null ? null : cell.logicalValue;
  }

  // ---- tags (L1/L2) ----

  /** Add tags to {@code value}; the tags travel with its shape from now on. */
  public static Cell tagValues(Object value, String... tagNames) {
    if (value == null || tagNames == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell current = cellOf(value);   // promotes an inline mark: tags need a cell
    TagSet tags = current == null ? TagSet.EMPTY : current.tags;
    for (String name : tagNames) {
      tags = tags.union(TagSet.of(scope.tags.intern(name)));
      scope.stats.tagInterns++;
    }
    if (current != null && tags == current.tags) {
      return current;
    }
    return internValue(scope, value,
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(current == null ? SourceSet.EMPTY : current.sources)
            .tags(tags)
            .op(Op.keep())
            .child(current));
  }

  /** The tag names carried by {@code value}. */
  public static List<String> tags(Object value) {
    Scope scope = CURRENT.get();
    if (scope != null && value != null && scope.smallMarks.get(value) != null) {
      return new ArrayList<String>();
    }
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<String>();
    }
    List<String> out = new ArrayList<String>();
    for (int id : cell.tags.ids()) {
      String name = scope.tags.name(id);
      if (name != null) {
        out.add(name);
      }
    }
    return out;
  }

  /** Whether {@code value} carries tag {@code tagName}. */
  public static boolean hasTag(Object value, String tagName) {
    Scope inlineScope = CURRENT.get();
    if (inlineScope != null && value != null && inlineScope.smallMarks.get(value) != null) {
      return false;
    }
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null || tagName == null) {
      return false;
    }
    Integer id = scope.tags.entry(tagName);
    return id != null && cell.tags.contains(id.intValue());
  }

  // ---- encode / validate (op with tag semantics) ----

  /** {@code result} is {@code source} put through an encoder that proves {@code encoding}. */
  public static Cell encode(Object source, Object result, String encoding) {
    return op(result, Op.encode(), cellOf(source), null, encoding, true);
  }

  /** {@code result} is {@code source} after a validator proved {@code tag} (e.g. validated). */
  public static Cell validate(Object source, Object result, String tag) {
    return op(result, Op.keep(), cellOf(source), null, tag, true);
  }

  // ---- structure: fields and elements ----

  /** Read field {@code name} of {@code holder} as its own tainted datum. */
  public static Cell fieldOf(Object fieldValue, Object holder, String name) {
    if (fieldValue == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell holderCell = scope.marks.get(holder);
    Cell read = holderCell == null ? null : holderCell.fieldTable.get(scope.names.intern(name));
    if (read != null && scope.marks.get(fieldValue) == null && !overCap(scope, fieldValue)) {
      scope.marks.put(fieldValue, read);
    }
    return read;
  }

  /** Write {@code fieldShape} into {@code holder}'s field {@code name}; returns the new holder cell. */
  public static Cell writeField(Object holder, String name, Cell fieldShape) {
    if (holder == null || name == null || fieldShape == null) {
      return cellOf(holder);
    }
    Scope scope = requireScope();
    Cell current = cellOf(holder);   // promotes an inline mark: a holder is a shape

    NameTable fields = current == null ? NameTable.EMPTY_FIELDS : current.fieldTable;
    fields = fields.with(scope.names.intern(name), fieldShape);
    return internValue(scope, holder,
        new Cell.Builder(scope)
            .length(0)
            .source(current == null ? fieldShape.sources : current.sources.union(fieldShape.sources))
            .tags(current == null ? TagSet.EMPTY : current.tags)
            .op(Op.keep())
            .fields(fields));
  }

  /** Read element {@code key} (an index or map key as text) of {@code container}. */
  public static Cell elementOf(Object elementValue, Object container, String key) {
    if (elementValue == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell containerCell = scope.marks.get(container);
    Cell read = containerCell == null ? null : containerCell.elementTable.get(scope.names.intern(key));
    if (read != null && scope.marks.get(elementValue) == null && !overCap(scope, elementValue)) {
      scope.marks.put(elementValue, read);
    }
    return read;
  }

  /** Put {@code elementShape} into {@code container}'s element {@code key}. */
  public static Cell writeElement(Object container, String key, Cell elementShape) {
    if (container == null || key == null || elementShape == null) {
      return cellOf(container);
    }
    Scope scope = requireScope();
    Cell current = scope.marks.get(container);
    NameTable elements = current == null ? NameTable.EMPTY_ELEMENTS : current.elementTable;
    elements = elements.with(scope.names.intern(key), elementShape);
    return internValue(scope, container,
        new Cell.Builder(scope)
            .length(0)
            .source(current == null ? elementShape.sources : current.sources.union(elementShape.sources))
            .tags(current == null ? TagSet.EMPTY : current.tags)
            .op(Op.keep())
            .elements(elements));
  }

  private static Cell op(
      Object value, Op op, Cell a, Cell b, String tagName, boolean addTag) {
    if (value == null || op == null) {
      return null;
    }
    Scope scope = requireScope();
    SourceSet base = a == null ? SourceSet.EMPTY : a.sources;
    SourceSet sources = b == null ? base : base.union(b.sources);
    TagSet tags = a == null ? TagSet.EMPTY : a.tags;
    if (addTag && tagName != null) {
      tags = tags.union(TagSet.of(scope.tags.intern(tagName)));
    }
    return internValue(scope, value,
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(sources)
            .tags(tags)
            .op(op)
            .child(a)
            .b(b));
  }

  /**
   * Raise or lower the expansion depth cap for the current scope.
   *
   * <p>The cap bounds recursion in {@code Expander}: past it a chain folds to one span per source,
   * which keeps the flow but loses the offsets. The default (4096) is sized for the stack, so a
   * deployment that legitimately builds deeper strings (a batch job assembling a large document)
   * can raise it — and should watch {@link StoreStats#depthCapped()} for what it gives up.
   *
   * @param depth the new cap; a non-positive value restores the default
   * @return the cap now in effect
   */
  public static int setExpansionDepthCap(int depth) {
    Scope scope = requireScope();
    scope.maxDepth = depth > 0 ? depth : DEFAULT_MAX_DEPTH;
    return scope.maxDepth;
  }

  /** The expansion depth cap in effect for the current scope. */
  public static int expansionDepthCap() {
    return requireScope().maxDepth;
  }

  /**
   * How many shapes the current scope's pool has interned this request.
   *
   * <p>This used to answer a weak-reference probe ("still strongly reachable"), which cost one
   * weak reference per cell ever interned — the largest single diagnostic overhead in the store
   * (measured: 200k handles for a 200k-value request). The pool's own live counter is the same
   * number for every caller's purpose (leak checks, diagnostics) at zero cost.
   */
  public static int aliveCells() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.pool.internedCount() + scope.smallMarks.size();
  }

  public static int valuesCount() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.values.size();
  }

  /** How many values (objects) this scope's value index currently holds (the cap's subject). */
  /** Whether {@code value} is tracked inline (no cell). Never promotes. */
  static boolean isInlineMarked(Object value) {
    Scope scope = CURRENT.get();
    return scope != null && value != null && scope.smallMarks.get(value) != null;
  }

  public static int trackedValues() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.marks.size() + scope.smallMarks.size();
  }

  // ---- execution subgraph ----

  /** Begin an execution trace (an interface call) on this thread's scope. */
  public static Trace beginTrace(String name) {
    Scope scope = requireScope();
    Trace trace = new Trace(scope.nextTraceId++, name, scope);
    scope.trace = trace;
    return trace;
  }

  /** Close the current trace: it keeps its flows and metadata; the scope outlives it. */
  public static Trace endTrace(Trace trace) {
    if (trace != null) {
      trace.close();
    }
    Scope scope = CURRENT.get();
    if (scope != null && scope.trace == trace) {
      scope.trace = null;
    }
    return trace;
  }

  /** The trace currently recording on this thread, or null. */
  public static Trace trace() {
    Scope scope = CURRENT.get();
    return scope == null ? null : scope.trace;
  }

  public static StoreStats stats() {
    Scope scope = CURRENT.get();
    return scope == null ? new StoreStats() : scope.stats;
  }

  /** Open a scope only if none is active; used by the decoder before it builds cells. */
  static void openScopeIfNeeded() {
    if (CURRENT.get() == null) {
      CURRENT.set(new Scope());
    }
  }

  /** The current scope's source table (the persistence module encodes against it). */
  public static SourceTable currentSources() {
    Scope scope = CURRENT.get();
    return scope == null ? null : scope.sources;
  }

  /** The current scope's name interner (the decode path builds tables with it). */
  static NameTable.NameInterner namesOfCurrentScope() {
    return requireScope().names;
  }

  /** Build a cell from decoded fields and intern it (used by {@link GraphCodec}). */
  static Cell newCellForDecode(
      int length, boolean objectLevel, SourceSet sources, TagSet tags, Op op, Cell a, Cell b,
      NameTable fields, NameTable elements) {
    Scope scope = requireScope();
    Cell cell = new Cell(scope.pool.nextId(), length, objectLevel, sources, tags, null, op, a, b,
        fields, elements);
    cell.nameTable = scope.names;
    return scope.pool.intern(cell);
  }

  /** Character length of a value for the store's length index. */
  static int lengthOf(Object value) {
    return value instanceof CharSequence ? ((CharSequence) value).length() : 0;
  }

  // ---- persistence support (the taint-persistence module's read side) ----

  /**
   * Every (value, cell) pair this thread's scope currently indexes, in no particular order.
   *
   * <p>A snapshot copy: the persistence module walks it on the request thread, decides which
   * values to move, and calls {@link #detach} or {@link #forget} per value. Returning the live map
   * would let the walker mutate the index mid-iteration.
   */
  public static java.util.List<Object[]> entries() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return new java.util.ArrayList<Object[]>();
    }
    final java.util.List<Object[]> out =
        new java.util.ArrayList<Object[]>(scope.marks.size() + scope.smallMarks.size());
    scope.marks.forEach((key, cell) -> out.add(new Object[] {key, cell}));
    // The inline tier is tracked too; a null cell tells the caller to promote (cellOf) before it
    // needs a graph (the persistence module does exactly that).
    scope.smallMarks.forEach((key, mark) -> out.add(new Object[] {key, null}));
    return out;
  }

  /**
   * Drop the root binding for {@code value} without touching its cells.
   *
   * <p>The persistence module encodes that cell's sub-graph first, then detaches it: the cells lose
   * their last strong edge and are collectable, which is the memory persistence buys back.
   *
   * @return the detached cell, or null when the value was not tracked
   */
  public static Cell detach(Object value) {
    Scope scope = CURRENT.get();
    if (scope == null || value == null) {
      return null;
    }
    scope.smallMarks.remove(value);
    Cell cell = scope.marks.remove(value);
    if (cell != null && cell.rooted) {
      cell.rooted = false;
      scope.rootCount--;
      scope.pool.unrefRoot(cell);
    }
    return cell;
  }

  /**
   * Drop {@code value}'s root binding and every reference the scope still held to its cell: the
   * value index entry AND the root counting edge. Unlike {@link #detach}, this leaves nothing of
   * the shape reachable from the store, so the JVM may collect the cells; the persistence module uses it
   * after encoding a value (there is no re-attach later, only {@link #attachRoot} with the decoded
   * graph).
   */
  public static void forget(Object value) {
    Scope scope = CURRENT.get();
    if (scope == null || value == null) {
      return;
    }
    scope.smallMarks.remove(value);
    Cell cell = scope.marks.remove(value);
    if (cell != null && cell.rooted) {
      // The root flag is the counting owner: clearing it WITHOUT unrefRoot keeps the cell alive.
      cell.rooted = false;
      scope.rootCount--;
      scope.pool.unrefRoot(cell);
    }
  }

  /**
   * Re-attach a cell (or a decoded copy of it) to {@code value}, making it a root again.
   *
   * @param value the value the shape belongs to
   * @param cell the cell, normally the result of {@link GraphCodec#decode} + {@link Graph#root}
   * @return the attached cell
   */
  public static Cell attachRoot(Object value, Cell cell) {
    Scope scope = requireScope();
    scope.marks.put(value, cell);
    if (!cell.rooted) {
      cell.rooted = true;
      scope.rootCount++;
      scope.pool.retainRoot(cell, null);
    }
    return cell;
  }

  // ---- snapshots ----

  /** A copy of this thread's marks, for a cross-thread hand-off. */
  public static Object snapshot() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return null;
    }
    Snapshot snapshot = new Snapshot();
    for (Map.Entry<String, Integer> e : scope.sources.entries()) {
      snapshot.sources.intern(e.getKey());
    }
    scope.marks.copyInto(snapshot.marks);
    scope.smallMarks.copyInto(snapshot.smallMarks);
    return snapshot;
  }

  /** Install {@code snapshot} on this thread, replacing its scope. */
  public static void restore(Object snapshot) {
    if (!(snapshot instanceof Snapshot)) {
      return;
    }
    Snapshot s = (Snapshot) snapshot;
    Scope scope = new Scope();
    for (Map.Entry<String, Integer> e : s.sources.entries()) {
      scope.sources.intern(e.getKey());
    }
    IdentityHashMap<Cell, Cell> resolved = new IdentityHashMap<Cell, Cell>();
    s.smallMarks.forEach((key, mark) -> scope.smallMarks.put(key, mark));
    s.marks.forEach(
        (key, cell) -> {
          Cell restored = restoreCell(scope, cell, resolved);
          scope.marks.put(key, restored);
          if (restored != null && !restored.rooted) {
            restored.rooted = true;
            scope.rootCount++;
            scope.pool.retainRoot(restored, null);
          }
        });
    CURRENT.set(scope);
  }

  private static Cell restoreCell(Scope scope, Cell cell, IdentityHashMap<Cell, Cell> resolved) {
    if (cell == null) {
      return null;
    }
    Cell done = resolved.get(cell);
    if (done != null) {
      return done;
    }
    // Explicit post-order stack: a chain is one level per append, and a 50k-append chain
    // overflows a recursive rebuild (measured). Each frame is (cell, childrenVisited).
    java.util.ArrayDeque<Object[]> stack = new java.util.ArrayDeque<Object[]>();
    stack.push(new Object[] {cell, Boolean.FALSE});
    while (!stack.isEmpty()) {
      Object[] frame = stack.peek();
      Cell current = (Cell) frame[0];
      if (resolved.containsKey(current)) {
        stack.pop();
        continue;
      }
      if (!Boolean.TRUE.equals(frame[1])) {
        frame[1] = Boolean.TRUE;
        if (current.a != null && !resolved.containsKey(current.a)) {
          stack.push(new Object[] {current.a, Boolean.FALSE});
        }
        if (current.b != null && !resolved.containsKey(current.b)) {
          stack.push(new Object[] {current.b, Boolean.FALSE});
        }
        // Fields/elements too: a shape can be deep in that direction as well.
        for (int i = 0; i < current.fieldTable.size(); i++) {
          Cell f = current.fieldTable.childAt(i);
          if (f != null && !resolved.containsKey(f)) {
            stack.push(new Object[] {f, Boolean.FALSE});
          }
        }
        for (int i = 0; i < current.elementTable.size(); i++) {
          Cell e = current.elementTable.childAt(i);
          if (e != null && !resolved.containsKey(e)) {
            stack.push(new Object[] {e, Boolean.FALSE});
          }
        }
        continue;
      }
      // Children done: rebuild this cell from the resolved copies.
      Cell a = current.a == null ? null : resolved.get(current.a);
      Cell b = current.b == null ? null : resolved.get(current.b);
      Cell built = new Cell(scope.pool.nextId(), current.length, current.objectLevel, current.sources,
          current.op, a, b);
      built.nameTable = current.nameTable;
      resolved.put(current, scope.pool.intern(built));
      stack.pop();
    }
    return resolved.get(cell);
  }

  // ---- internals ----

  /** Field/element names of a table, rendered through the scope's interner. */
  private static List<String> namesOf(Scope scope, NameTable table) {
    List<String> out = new ArrayList<String>(table.size());
    for (int i = 0; i < table.size(); i++) {
      String name = scope.names.name(table.nameIdAt(i));
      if (name != null) {
        out.add(name);
      }
    }
    return out;
  }

  private static Scope requireScope() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      scope = new Scope();
      CURRENT.set(scope);
    }
    return scope;
  }

  /**
   * The in-request collector: run one mark-and-sweep when the graph has grown past the budget.
   *
   * <p>Two guards keep this from becoming a quadratic tax on a request whose graph is almost
   * entirely live. First, a checkpoint that reclaims nothing doubles the budget: re-marking the
   * same live set every few thousand writes is pure cost, so the next one waits further
   * ({@code sinceCheckpoint} is the countdown, measured in cells). Second, a checkpoint runs at
   * most once per {@code maxNodes} cells written, which bounds its share of the request's work
   * even when it keeps reclaiming (the live set is dropping) and the doubling resets.
   */
  private static void maybeAutoCheckpoint(Scope scope) {
    if (scope.maxNodes <= 0) {
      return;
    }
    int live = scope.pool.size();
    if (live <= scope.maxNodes) {
      scope.sinceCheckpoint = 0;
      return;
    }
    if (scope.sinceCheckpoint > 0) {
      scope.sinceCheckpoint--;
      return;
    }
    int released = scope.pool.checkpoint(scope.marks);
    scope.stats.checkpoints++;
    // A sweep that found nothing new to free is paying to re-mark the same live set: back off by
    // doubling the budget so the next one is further away. A sweep that freed something keeps
    // the budget, because the graph is churning.
    if (released == 0) {
      scope.maxNodes = scope.maxNodes > (1 << 22) ? scope.maxNodes : scope.maxNodes * 2;
    }
    scope.sinceCheckpoint = scope.maxNodes;
  }

  /**
   * Bind a derived value's cell in the scope's value map <em>without</em> counting it as a new root
   * when the value is only an intermediate. Deformations call this for the result: the result is
   * reachable by whoever asked for it, and the input values keep whatever root state they had. This
   * is what removes the "every intermediate is a root" cost — a caller never has to release the
   * hundreds of intermediate shapes a chain builds.
   */
  private static Cell internDerived(Scope scope, Object value, Cell.Builder builder) {
    // A value already known keeps resolving its shape; only a NEW entry can push past the cap.
    if (overCap(scope, value)) {
      return scope.marks.get(value);
    }
    Cell built = builder.build();
    built.nameTable = scope.names;
    Cell cell = scope.pool.intern(built);
    scope.stats.cellsCreated++;
    scope.stats.maxCells = Math.max(scope.stats.maxCells, scope.pool.indexed());
    // Index the derived value so later ops can find it, but do not make it a root: a value is
    // alive because someone holds it, and only an explicit retain() or a source tag makes it one.
    Cell previous = scope.marks.put(value, cell);
    if (previous != null && previous != cell && previous.rooted) {
      previous.rooted = false;
      cell.rooted = true;
      scope.pool.retainRoot(cell, previous);
    }
    maybeAutoCheckpoint(scope);
    return cell;
  }

  private static Cell internValue(Scope scope, Object value, Cell.Builder builder) {
    if (overCap(scope, value)) {
      return scope.marks.get(value);
    }
    Cell candidate = builder.build();
    candidate.nameTable = scope.names;
    Cell cell = scope.pool.intern(candidate);
    if (cell != candidate) {
      scope.stats.interningHits++;
    }

    scope.stats.cellsCreated++;
    scope.stats.maxCells = Math.max(scope.stats.maxCells, scope.pool.indexed());
    Cell previous = scope.marks.put(value, cell);
    if (previous != null && previous != cell && previous.rooted) {
      previous.rooted = false;
      scope.rootCount--;
    }
    if (!cell.rooted) {
      cell.rooted = true;
      scope.rootCount++;
      scope.pool.retainRoot(cell, previous == cell ? null : previous);
    }
    maybeAutoCheckpoint(scope);
    return cell;
  }

  /**
   * Whether a NEW value must be refused because this scope already tracks the cap.
   *
   * <p>Only new identities are refused: a value that already has a shape keeps updating it, so a
   * request that has hit the cap still follows the data it already knew (a long-built string keeps
   * its slices) instead of silently going blind mid-request. The overflow is reported once per
   * scope so an operator can see that the store ceded the rest of this request.
   */
  private static boolean overCap(Scope scope, Object value) {
    if (scope.maxValues <= 0
        || scope.marks.size() + scope.smallMarks.size() < scope.maxValues) {
      return false;
    }
    if (scope.marks.get(value) != null || scope.smallMarks.get(value) != null) {
      return false;
    }
    if (!scope.overflowed) {
      scope.overflowed = true;
      System.err.println(
          "[open-iast-store] scope reached " + scope.maxValues
              + " tracked values; new values are not tracked for the rest of this request");
    }
    return true;
  }

  private static List<Range> expand(Scope scope, Cell cell) {
    List<Range> cached = scope.cache.get(cell);
    if (cached != null) {
      scope.stats.expansionCacheHits++;
      return cached;
    }
    List<Range> ranges =
        Expander.expand(cell, scope.sources, scope.maxDepth, TaintGraph.MAX_SLICES);
    if (Expander.lastDepthCapped > 0) {
      scope.stats.depthCapped += Expander.lastDepthCapped;
    }
    scope.stats.expansions++;
    scope.cache.put(cell, ranges);
    return ranges;
  }

  private static Cell lastCell(Object[] parts) {
    Cell last = null;
    if (parts != null) {
      for (Object part : parts) {
        Cell c = cellOf(part);
        if (c != null) {
          last = c;
        }
      }
    }
    return last;
  }

  /** A request's whole state: values, sources and one capped expansion cache. */
  static final class Scope {
    final CellPool pool = new CellPool();
    final SourceTable sources = new SourceTable();
    final TagTable tags = new TagTable();
    final TaintValuePool values = new TaintValuePool();
    /** Field/element names as dense ids, shared by every shape of this request. */
    final NameTable.NameInterner names = new NameTable.NameInterner();
    /**
     * value -> its current shape (a pure index; NOT a root set). A compact identity table with
     * WEAK keys: a request that morphs one string 50k times creates 50k intermediate strings, and
     * a strong key held every one of them on the heap (measured: 1.2 GB for a 50k-char chain, the
     * sum of all intermediate lengths). The cell graph is still strong — a slice a sink already
     * recorded can be expanded after the text is collected — but the text itself is the
     * application's to drop. A cleared key means "not tracked any more"; the checkpoint sweeps it.
     */
    final IdentityTable<Cell> marks = new IdentityTable<Cell>(true);
    /**
     * The MID tier's index: a single-source, shape-free text LONGER than {@link SmallMark#MAX_LENGTH}
     * but short enough that a full cell's fixed cost dominates, keyed by {@code (length, source)}.
     *
     * <p>Without it, tagging such a value built a candidate {@link Cell} (~200 B) on every call and
     * the pool then threw it away as an interning miss — measured 18 ns at 16 chars vs 69 ns at 17,
     * a hard cliff at the inline tier's edge. The index hands back the shared cell directly, so the
     * mid band costs a table lookup, not a cell allocation. (Distinct values of the same length
     * and source already interned to ONE cell — taint tracks length and source, not text — so the
     * index cannot conflate anything the pool would have kept apart.)
     */
    final LongKeyTable<Cell> leafIndex = new LongKeyTable<Cell>();
    /**
     * The last append parts, newest last: the history the CYCLE detector reads.
     *
     * <p>A single-part loop is caught by the previous node's own REPEAT record; an ALTERNATING loop
     * ({@code p1,p2,p1,p2…}) is not, because no single node knows the cycle. A ring of the last
     * parts lets the detector see a period of 2 or 3 the moment its first full cycle completes.
     */
    final Cell[] recentParts = new Cell[8];
    int recentCount;
    /** The value the previous append produced (this append's oldValue), or null outside a chain. */
    Object ringChain;
    /**
     * The inline tier: a short, single-source, untagged value's whole taint state as one packed
     * long (see {@link SmallMark}). A value lives in exactly one of this table and {@link marks};
     * the first read that needs a real cell promotes it.
     */
    final IdentityTable<Long> smallMarks = new IdentityTable<Long>(true);
    /**
     * Explicit roots: only these keep the graph alive between checkpoints. Counted through
     * {@link CellPool}, not held as a table — one reference-count slot per cell instead of an
     * identity-map entry per root.
     */
    int rootCount;
    final LinkedHashMap<Cell, List<Range>> cache = new LimitedCache();
    final StoreStats stats = new StoreStats();
    /**
     * The expansion depth cap. A chain deeper than this folds to whole-value spans (the flow is
     * kept, the offsets blur). Not final on purpose: a product with very deep builders can raise
     * it through {@link #setExpansionDepthCap(int)} when the stack allows.
     */
    int maxDepth = DEFAULT_MAX_DEPTH;
    /** Budget: when tracked cells exceed this, a checkpoint runs automatically. 0 = off. */
    int maxNodes = 0;
    /** The most values this scope tracks before new identities are refused (see {@link #overCap}). */
    int maxValues = DEFAULT_MAX_TRACKED_VALUES;
    /** Whether the cap notice for this scope has been printed; one line, not one per value. */
    boolean overflowed;
    /** Countdown to the next automatic checkpoint; avoids collecting on every propagation. */
    int sinceCheckpoint = 0;
    /** The execution trace currently recording, if any. */
    Trace trace;
    /** Monotonic trace id within the scope. */
    long nextTraceId = 1;
  }

  /** Weak handles to every cell this scope ever interned, for leak tests and diagnostics. */
  static final class LeakProbe {
    private final java.util.List<java.lang.ref.WeakReference<Cell>> live =
        new java.util.ArrayList<java.lang.ref.WeakReference<Cell>>();

    synchronized void track(Cell cell) {
      live.add(new java.lang.ref.WeakReference<Cell>(cell));
    }

    synchronized void clear() {
      live.clear();
    }

    /** Number of tracked cells still strongly reachable. */
    synchronized int alive() {
      int n = 0;
      for (java.lang.ref.WeakReference<Cell> w : live) {
        if (w.get() != null) {
          n++;
        }
      }
      return n;
    }
  }

  /** An LRU cache of expanded slices, capped so a long request cannot grow it without bound. */
  private static final class LimitedCache extends LinkedHashMap<Cell, List<Range>> {
    private static final long serialVersionUID = 1L;

    LimitedCache() {
      super(16, 0.75f, true);
    }

    @Override
    protected boolean removeEldestEntry(Map.Entry<Cell, List<Range>> eldest) {
      return size() > EXPAND_CACHE;
    }
  }

  /** Transportable copy of a scope's marks, for a cross-thread hand-off. */
  public static final class Snapshot {
    /** value -> its current shape (a pure index; NOT a root set). */
    final IdentityTable<Cell> marks = new IdentityTable<Cell>();
    /** The inline tier: value -> packed small mark (see {@link SmallMark}). */
    final IdentityTable<Long> smallMarks = new IdentityTable<Long>();
    final SourceTable sources = new SourceTable();
  }
}
