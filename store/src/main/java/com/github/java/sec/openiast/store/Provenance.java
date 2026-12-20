package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.List;

/**
 * A step in a value's deformation history: what op was applied and to which logical input. This is
 * what lets a report answer "why is this slice tainted" — not just "which source", but the path the
 * data took to reach the sink (concatenated, then trimmed, then HTML-encoded, ...).
 *
 * <p>The list is produced by walking a {@link Cell}'s {@code op}/{@code a}/{@code b} chain up to
 * its sources; it is read-only and computed on demand, exactly like slices.
 */
public final class Provenance {

  /** One deformation step, with the source labels that entered at or before it. */
  public static final class Step {
    private final int depth;
    private final OpKind kind;
    private final String detail;
    private final List<String> sources;

    Step(int depth, OpKind kind, String detail, List<String> sources) {
      this.depth = depth;
      this.kind = kind;
      this.detail = detail;
      this.sources = sources;
    }

    public int getDepth() {
      return depth;
    }

    public OpKind getKind() {
      return kind;
    }

    /** A short, human-readable parameter rendering of the op (may be empty). */
    public String getDetail() {
      return detail;
    }

    /** Source labels present at this step (empty for a source-free intermediate). */
    public List<String> getSources() {
      return sources;
    }

    @Override
    public String toString() {
      return kind + (detail.isEmpty() ? "" : "(" + detail + ")")
          + (sources.isEmpty() ? "" : " src=" + sources);
    }
  }

  private Provenance() {
  }

  /**
   * Walk {@code cell}'s op chain, emitting one step per deformation (deepest input first).
   *
   * <p>The walk starts at the sink cell (depth 0, the most recent deformation) and follows the
   * primary child; {@code maxSteps} therefore keeps the NEWEST steps of the path, which is the
   * part a report wants ("what was done to this value last"). The head of a 4,000-step chain (each
   * {@code + "x"}) is never useful and is what makes a report allocate; measured, 256 steps of a
   * 20,000-step chain still cost ~54 ms from a 250-frame-deep dispatch, which is why the budget is
   * a hard stop rather than a per-step decision.
   */
  public static List<Step> of(Cell cell, SourceTable table, int maxSteps) {
    List<Step> out = new ArrayList<Step>();
    if (cell == null) {
      return out;
    }
    // Collect the newest steps (depth 0 upward), then reverse so the oldest kept input is first.
    List<Step> chain = new ArrayList<Step>();
    int depth = 0;
    Cell current = cell;
    while (current != null && depth < maxSteps) {
      List<String> labels = current.labels(table);
      chain.add(new Step(depth, current.op.kind, detail(current.op), labels));
      // Follow the CARRIER, not blind `a`: the deformation semantics differ per op —
      //   APPEND: the tainted data is in `b` (a clean prefix + the appended value at offset p1);
      //   CONCAT/FORMAT: b holds the appended/later input;
      //   everything else (SUBSET/CASE/TRIM/REPLACE/DELETE/INSERT/OVERWRITE/SPLIT): the op
      //   transformed `a`. Following `a` alone used to stop the path at the first prefix
      //   concatenation (measured: a 100-morph chain reported "KEEP -> TRIM", 2 steps).
      current = carrierOf(current);
      depth++;
    }
    for (int i = chain.size() - 1; i >= 0; i--) {
      out.add(chain.get(i));
    }
    return out;
  }

  /**
   * The child the value's text came from: `b` when the op APPENDS (the tagged data is the appended
   * part; `a` is the clean prefix), otherwise `a` (the input the op transformed). A null carrier
   * prefers the other child, so a chain never ends one step early because one side is untracked.
   */
  private static Cell carrierOf(Cell cell) {
    switch (cell.op.kind) {
      case APPEND:
      case CONCAT:
        return cell.b != null ? cell.b : cell.a;
      default:
        if (cell.a != null) {
          return cell.a;
        }
        return cell.b;
    }
  }

  /** A single-line rendering of the chain, oldest first. */
  public static String format(List<Step> steps) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < steps.size(); i++) {
      if (i > 0) {
        out.append(" -> ");
      }
      out.append(steps.get(i).kind);
    }
    return out.toString();
  }

  /** The parameter rendering of an op, for a caller that builds a step without a full chain. */
  static String detailFor(Op op) {
    return detail(op);
  }

  private static String detail(Op op) {
    if (op == null) {
      return "";
    }
    switch (op.kind) {
      case APPEND:
        return "off=" + op.p1;
      case SUBSET:
        return op.p1 + ".." + op.p2;
      case INSERT:
        return "at=" + op.p1 + ",len=" + op.p2;
      case DELETE:
        return op.p1 + ".." + op.p2;
      case REPLACE:
        return op.p1 + ".." + op.p2 + ",new=" + op.p3;
      case TRIM:
        return "left=" + op.p1 + ",right=" + op.p2;
      case CONCAT:
        return "firstLen=" + op.p1;
      case OVERWRITE:
        return "at=" + op.p1 + ",len=" + op.p2;
      case SPLIT:
        return op.p1 + ".." + op.p2;
      default:
        return "";
    }
  }
}
