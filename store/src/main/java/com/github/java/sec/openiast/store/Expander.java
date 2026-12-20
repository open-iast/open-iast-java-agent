package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.List;

/**
 * Reconstructs slices from a {@link Cell} graph on demand.
 *
 * <p>Each cell's slices live in its own coordinate space {@code [0, length)}. An op splits the
 * requested window into the sub-windows that came from child {@code a} and child {@code b}, recurses
 * in each child's own coordinates, and translates the child's slices back into the parent's space
 * with a constant shift. Leaves (a source, or an op whose offsets cannot be recovered) emit directly.
 *
 * <p>The recursion is depth-capped: past {@code maxDepth} the prefix folds to a whole-value mark
 * per source, so a very long chain cannot overflow the stack and never loses a source.
 */
public final class Expander {

  private Expander() {
  }

  /** Expand {@code cell} to slices in its own coordinate space, merged and capped. */
  public static List<Range> expand(Cell cell, SourceTable table, int maxDepth, int cap) {
    lastDepthCapped = 0;
    // A null cell is "no shape", i.e. no slices: a caller legitimately reaches here with a value
    // that was never marked (rangesOf(cellOf(unmarked))), and expandGuarded dereferences
    // cell.length. Returning an empty list is the answer that keeps a sink report from failing a
    // request over its own bookkeeping (the same reason the StackOverflowError below is absorbed).
    if (cell == null) {
      return new ArrayList<Range>();
    }
    List<Range> raw = new ArrayList<Range>();
    expandGuarded(cell, table, maxDepth, raw);
    return TaintGraph.normalize(raw, cap);
  }

  /**
   * Walk {@code cell}, degrading to a whole-value mark per source when the stack runs out.
   *
   * <p>{@code expandInto} recurses once per level of the deformation chain. The depth cap
   * ({@code maxDepth}, 4096) keeps that inside the default stack on a fresh thread, but a caller
   * that has already used a large part of its stack leaves the same recursion no room: measured,
   * the same 20,000-append chain expands from a fresh thread and throws
   * {@link StackOverflowError} once an earlier deep call consumed part of the stack. A sink report
   * must never fail a request over its own bookkeeping, so the overflow is absorbed here and the
   * value folds to the whole-value mark the depth cap already produces — sources are kept, only
   * the exact slice offsets degrade.
   */
  private static void expandGuarded(Cell cell, SourceTable table, int maxDepth, List<Range> out) {
    try {
      expandInto(cell, 0, 0, cell.length, 0, table, maxDepth, out);
    } catch (StackOverflowError tooDeep) {
      // The partial walk unwound; discard it and emit one span per source, the same shape the
      // depth cap emits. (Clearing the list is what keeps two halves of one value apart.)
      out.clear();
      for (int id : cell.sources.ids()) {
        out.add(new Range(0, cell.length, table.label(id)));
      }
    }
  }

  /** The length of one REPEAT period: p1 for a part repeat, or the whole-cycle unit's length. */
  private static int periodLen(Op op) {
    return Math.max(0, op.p1);
  }

  /** How many times the last expansion hit the depth cap and degraded to whole-value spans. */
  public static int lastDepthCapped;

  /** The raw spans before merge/cap (for tests and diffing). */
  static List<Range> expandRaw(Cell cell, SourceTable table, int maxDepth) {
    List<Range> out = new ArrayList<Range>();
    expandGuarded(cell, table, maxDepth, out);
    return out;
  }

  /**
   * Emit slices for the window {@code [lo,hi)} of {@code cell}, translated into the output space by
   * {@code shift} (so a child's coordinates become the parent's).
   */
  private static void expandInto(
      Cell cell, int depth, int lo, int hi, int shift,
      SourceTable table, int maxDepth, List<Range> out) {
    if (cell == null) {
      return;
    }
    // A structured cell (an object/bean/container) is not a character window: expand each field
    // and element in its own space, prefixed with the field name so sinks and tests can tell them
    // apart.
    if (!cell.fieldTable.isEmpty() || !cell.elementTable.isEmpty()) {
      // The dense arrays: no Map view, no per-entry wrapper while walking a shape.
      for (int i = 0; i < cell.fieldTable.size(); i++) {
      Cell f = cell.fieldTable.childAt(i);
        expandInto(f, depth + 1, 0, f.length, shift + cell.length, table, maxDepth, out);
      }
      for (int i = 0; i < cell.elementTable.size(); i++) {
      Cell e = cell.elementTable.childAt(i);
        expandInto(e, depth + 1, 0, e.length, shift + cell.length, table, maxDepth, out);
      }
      return;
    }
    int from = Math.max(0, Math.min(lo, cell.length));
    int to = Math.max(from, Math.min(hi, cell.length));
    if (from >= to) {
      return;
    }
    if (cell.op.isWholeValue()) {
      for (int id : cell.sources.ids()) {
        out.add(new Range(shift, shift + cell.length, table.label(id)));
      }
      return;
    }
    // A true leaf is a source (KEEP with no children). An APPEND/UNION with a null child is a
    // deformation whose first operand was untracked, not a leaf — it must fall through so the
    // second operand is placed at the right offset.
    boolean leaf =
        cell.op.kind == OpKind.KEEP
            && cell.a == null && cell.b == null
            && cell.fieldTable.isEmpty() && cell.elementTable.isEmpty();
    if (leaf) {
      for (int id : cell.sources.ids()) {
        out.add(new Range(from + shift, to + shift, table.label(id)));
      }
      return;
    }
    if (depth >= maxDepth) {
      // The one silent degradation in the engine: past the depth cap the slices fold to one span
      // per source. The flow is kept (a source is never lost), only the offsets blur — so it must
      // be counted, not silent: a product needs to know that its report for this request is coarse.
      lastDepthCapped++;
      for (int id : cell.sources.ids()) {
        out.add(new Range(shift, shift + cell.length, table.label(id)));
      }
      return;
    }
    int aLen = cell.a == null ? 0 : cell.a.length;
    switch (cell.op.kind) {
      case REPEAT: {
        // A collapsed append loop: {@code prefix + part * count}. Expand in the same coordinates
        // the uncompressed chain would use, so a sink cannot tell the two apart:
        //   child a  = everything before the first repetition (a.length == p3)
        //   child b  = ONE copy of the part
        // The window [lo,hi) is split into the prefix part (maps onto a), and the repeated span,
        // which maps onto b's coordinates modulo the period.
        int periodLen = periodLen(cell.op);
        int count = Math.max(0, cell.op.p2);
        int prefix = Math.max(0, cell.op.p3);
        if (periodLen <= 0 || count <= 0) {
          break;
        }
        // Prefix: [0, prefix) of the result maps 1:1 onto child a. (p3 is 0 for a whole-cycle
        // REPEAT, in which case child a IS the repeating unit and is handled below.)
        if (cell.a != null && prefix > 0 && to > 0) {
          expandInto(cell.a, depth + 1, Math.min(from, prefix), Math.min(to, prefix), shift,
              table, maxDepth, out);
        }
        // Repetitions: [prefix, prefix + count*periodLen). The repeating unit is "the period":
        // one part (b) over a whole-cycle repeat (a). Each character at absolute position x came
        // from the unit at (x - prefix) % periodLen, in the unit's own [0, periodLen) window.
        // p2 is the character length the repeated span covers (for a whole cycle: its length;
        // for a partially appended next cycle: the covered prefix of it). It is NOT a cycle
        // count — a cycle's steps do not divide evenly when the prefix leaves it mid-way.
        int repeatEnd = prefix + count;
        int rFrom = Math.max(from, prefix);
        int rTo = Math.min(to, repeatEnd);
        Cell unit = prefix > 0 ? cell.b : cell.a;
        if (unit != null && rFrom < rTo) {
          // Walk the period-aligned blocks that intersect [rFrom, rTo). One block is one copy of
          // the unit, placed at `absolute`; inside it the window is [bLo, bHi) of the unit.
          int startOffset = rFrom - prefix;
          int block = (startOffset / periodLen) * periodLen;
          int absolute = prefix + block;
          while (absolute < rTo) {
            int bLo = Math.max(0, rFrom - absolute);
            int bHi = Math.min(periodLen, rTo - absolute);
            if (bLo < bHi) {
              expandInto(unit, depth + 1, bLo, bHi, shift + absolute, table, maxDepth, out);
            }
            absolute += periodLen;
          }
        }
        break;
      }
      case APPEND: {
        // b starts at the append offset (op.p1), which is correct even when a is an untracked
        // clean prefix (a == null with aLen == 0 would otherwise mis-place b at 0).
        int offset = Math.max(0, cell.op.p1);
        if (cell.a != null) {
          expandInto(cell.a, depth + 1, from, Math.min(to, cell.a.length), shift, table, maxDepth, out);
        }
        if (cell.b != null) {
          expandInto(
              cell.b, depth + 1, Math.max(0, from - offset), to - offset,
              shift + offset, table, maxDepth, out);
        }
        break;
      }
      case CONCAT:
        expandInto(cell.a, depth + 1, from, Math.min(to, aLen), shift, table, maxDepth, out);
        if (cell.b != null) {
          expandInto(
              cell.b, depth + 1, Math.max(0, from - aLen), to - aLen,
              shift + aLen, table, maxDepth, out);
        }
        break;
      case SUBSET: {
        int s = cell.op.p1;
        int e = cell.op.p2;
        expandInto(cell.a, depth + 1, from + s, Math.min(to + s, e), shift - s, table, maxDepth, out);
        break;
      }
      case CASE:
        expandInto(cell.a, depth + 1, from, Math.min(to, aLen), shift, table, maxDepth, out);
        break;
      case ENCODE:
        // Encoders change length (escaping), so the whole result inherits the child's flow.
        for (int id : cell.a.sources.ids()) {
          out.add(new Range(shift, shift + cell.length, table.label(id)));
        }
        break;
      case TRIM: {
        // Op.p1/p2 are the counts passed to Store.trim(source, result, left, right): the result
        // starts at `left`, and the source's last `right` characters are gone. The sub-window
        // [from,to) of the RESULT maps to [from+left, to+left) of the SOURCE, clipped to the
        // source's retained tail. This is exact (used to borrow CASE's aLen clip, which dropped
        // the source's prefix whenever `left > 0` — measured: the first trim of a tagged value
        // lost every slice and the whole chain downstream was clean).
        int left = cell.op.p1;
        int right = cell.op.p2;
        int retainedEnd = aLen - right;
        int mappedFrom = from + left;
        int mappedTo = Math.min(to + left, retainedEnd);
        if (mappedFrom >= mappedTo) {
          // The slice window fell entirely in trimmed padding: a whole-value fallback keeps the
          // source rather than silently reporting a clean result.
          for (int id : cell.sources.ids()) {
            out.add(new Range(shift, shift + cell.length, table.label(id)));
          }
          break;
        }
        expandInto(cell.a, depth + 1, mappedFrom, mappedTo, shift - left, table, maxDepth, out);
        break;
      }
      case INSERT: {
        int pos = cell.op.p1;
        int len = cell.op.p2; // the inserted length
        expandInto(cell.a, depth + 1, from, Math.min(to, pos), shift, table, maxDepth, out);
        if (cell.b != null) {
          expandInto(
              cell.b, depth + 1, Math.max(0, from - pos), Math.min(to - pos, len),
              shift + pos, table, maxDepth, out);
        }
        if (to > pos + len) {
          expandInto(
              cell.a, depth + 1, Math.max(pos, from - len), to - len,
              shift + len, table, maxDepth, out);
        }
        break;
      }
      case DELETE: {
        int dFrom = cell.op.p1;
        int dTo = cell.op.p2;
        int removed = dTo - dFrom;
        expandInto(cell.a, depth + 1, from, Math.min(to, dFrom), shift, table, maxDepth, out);
        if (to > dFrom) {
          expandInto(
              cell.a, depth + 1, Math.max(dTo, from + removed), to + removed,
              shift - removed, table, maxDepth, out);
        }
        break;
      }
      case REPLACE: {
        int rFrom = cell.op.p1;
        int rTo = cell.op.p2;
        int newLen = cell.op.p3;
        int delta = newLen - (rTo - rFrom);
        expandInto(cell.a, depth + 1, from, Math.min(to, rFrom), shift, table, maxDepth, out);
        if (cell.b != null) {
          expandInto(
              cell.b, depth + 1, Math.max(0, from - rFrom), Math.min(to - rFrom, newLen),
              shift + rFrom, table, maxDepth, out);
        }
        if (to > rFrom + newLen) {
          expandInto(
              cell.a, depth + 1, Math.max(rTo, from - delta), to - delta,
              shift + delta, table, maxDepth, out);
        }
        break;
      }
      case OVERWRITE: {
        int pos = cell.op.p1;
        int len = cell.op.p2;
        expandInto(cell.a, depth + 1, from, Math.min(to, pos), shift, table, maxDepth, out);
        if (cell.b != null) {
          expandInto(
              cell.b, depth + 1, Math.max(0, from - pos), Math.min(to - pos, len),
              shift + pos, table, maxDepth, out);
        }
        if (to > pos + len) {
          expandInto(cell.a, depth + 1, Math.max(pos + len, from), to, shift, table, maxDepth, out);
        }
        break;
      }
      case UNION:
        if (cell.a != null) {
          expandInto(cell.a, depth + 1, 0, cell.a.length, shift, table, maxDepth, out);
        }
        if (cell.b != null) {
          expandInto(cell.b, depth + 1, 0, cell.b.length, shift + (cell.a == null ? 0 : cell.a.length),
              table, maxDepth, out);
        }
        break;
      case SPLIT: {
        int s = cell.op.p1;
        int e = cell.op.p2;
        expandInto(cell.a, depth + 1, from + s, Math.min(to + s, e), shift - s, table, maxDepth, out);
        break;
      }
      default:
        for (int id : cell.sources.ids()) {
          out.add(new Range(from + shift, to + shift, table.label(id)));
        }
        break;
    }
  }
}
