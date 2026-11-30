package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintRange;
import java.util.ArrayList;
import java.util.List;

/**
 * Lossy transforms: where slicing loses its bearings. The base keeps exact slices through any
 * length-preserving or length-arithmetic operation it hooks, but a decode/parse/normalise step
 * rebuilds the string from scratch — the output's taint lives in characters whose origin offsets
 * no longer exist. The ASan family's answer is to stop pretending: re-tag the whole output, or
 * drop the mark when the transform is a decode (a decoded value is attacker data again).
 *
 * <p>This is the product-side policy for "call it a boundary": after a transform the plugin
 * declares, either
 * <ul>
 *   <li>{@code PROPAGATE} — the attacker still controls the output, but only the whole value can
 *       be attributed: copy every source onto the full result;
 *   <li>{@code SANITIZE} — the transform proved the value is safe for a sink kind: drop its marks;
 *   <li>{@code STALE} — the mark is meaningless now (a value truncated below one character, a
 *       regex split whose pieces no longer correspond): drop the per-character slices but keep a
 *       whole-value mark so "tainted" survives.
 * </ul>
 */
public final class TransformTaint {

  /** How a transform affects a value's taint; the product names one in its rule pack. */
  public enum Mode {
    PROPAGATE,
    SANITIZE,
    STALE
  }

  private TransformTaint() {}

  /**
   * The base keeps the taint of {@code value} but loses its slice arithmetic: mark the whole output
   * with every source the input carried, exactly as {@code Taint.propagate} does for the
   * generic case. Returns the sources that were copied.
   */
  public static List<String> propagateWhole(Object input, Object output) {
    if (input == null || output == null) {
      return new ArrayList<String>();
    }
    List<String> sources = Taint.sources(input);
    for (String source : sources) {
      Taint.tag(output, source);
    }
    return sources;
  }

  /**
   * Keep "this is attacker-influenced" without claiming a character span: replace the value's
   * literal slices with one whole-value mark per source. This is what a split/truncate/normalise
   * that scrambled offsets should do, so a later sink still sees it but no report points at a
   * character index that is now wrong.
   */
  public static void keepAsStaleSpan(Object value) {
    if (value == null) {
      return;
    }
    List<String> sources = Taint.sources(value);
    if (sources.isEmpty()) {
      return;
    }
    Taint.untaint(value);
    for (String source : sources) {
      Taint.tag(value, source);
    }
  }

  /**
   * Clear the value. A sanitiser (a validator, a cast to a typed id, an encoder the rule pack
   * trusts) uses this; it is the same call as {@code Taint.untaint}.
   *
   * @return true when at least one mark was removed
   */
  public static boolean clear(Object value) {
    return Taint.untaint(value);
  }

  /**
   * Re-map the slices of a rebuilt string onto its output by character containment: a tainted
   * character of the input whose text still occurs, in order, in the output widens the output mark
   * over that occurrence. This is the honest middle ground for length-changing transforms that are
   * not pure decodes (a {@code trim} that dropped whitespace, an up/down-cased value): the whole
   * output is tainted if any of its characters came from tainted input.
   *
   * <p>It is deliberately conservative and ends up marking the whole output unless the transform
   * clearly maps a contiguous run. Use {@link #propagateWhole} when the transform is opaque.
   *
   * @return the span list the output ends with (for logging/tests)
   */
  public static List<int[]> remapByContainment(Object input, String output) {
    List<int[]> spans = new ArrayList<int[]>();
    if (input == null || output == null || output.isEmpty()) {
      return spans;
    }
    List<TaintRange> ranges = Taint.ranges(input);
    String in = String.valueOf(input);
    for (TaintRange range : ranges) {
      int from = Math.max(0, Math.min(range.getStart(), in.length()));
      int to = Math.max(from, Math.min(range.getEnd(), in.length()));
      if (from >= to) {
        continue;
      }
      String needle = in.substring(from, to).trim();
      if (needle.isEmpty()) {
        continue;
      }
      int at = output.indexOf(needle);
      if (at >= 0) {
        spans.add(new int[] {at, at + needle.length()});
      } else {
        // The exact run does not survive: the transform changed the characters too much to
        // attribute a span, so the whole output is the honest answer.
        spans.add(new int[] {0, output.length()});
        return spans;
      }
    }
    return spans;
  }
}
