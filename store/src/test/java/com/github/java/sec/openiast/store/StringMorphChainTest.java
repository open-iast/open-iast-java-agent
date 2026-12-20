package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The classic IAST shape: one logical string morphed over and over. What has to stay true:
 * taint survives every step, the final slices are the source's, provenance reaches the source, and
 * the chain's memory is not the sum of all intermediate texts.
 */
class StringMorphChainTest {

  @BeforeEach
  void open() {
    Store.openScope();
    Store.setValueCap(0);
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  private static List<String> render(List<Range> ranges) {
    List<String> out = new ArrayList<String>();
    for (Range r : ranges) {
      out.add(r.getStart() + ".." + r.getEnd() + ":" + r.getSource());
    }
    return out;
  }

  /** 100 mixed deformations in a row: taint, slices, and provenance all survive. */
  @Test
  void aHundredMixedMorphsKeepTheirSourceAndTheirPath() {
    String cur = "1 OR 1=1";
    Store.tag(cur, "http.parameter:q");
    String[] ops = {"concat", "substring", "upper", "trim", "replace", "format", "insert", "selfappend"};
    for (int i = 0; i < 100; i++) {
      String op = ops[i % ops.length];
      String next;
      switch (op) {
        case "concat":
          next = "P" + cur;
          Store.append("P", next, cur, 1);
          break;
        case "substring":
          next = cur.length() > 2 ? cur.substring(1) : cur;
          Store.subset(cur, next, 1, cur.length());
          break;
        case "upper":
          next = cur.toUpperCase();
          Store.caseChange(cur, next);
          break;
        case "trim": {
          String padded = " " + cur + " ";
          Store.append(" ", padded, cur, 1);     // padded = clean " " + cur + clean " "
          next = padded.trim();
          Store.trim(padded, next, 1, 1);
          break;
        }
        case "replace":
          next = cur.replace('O', '0');
          Store.replace(cur, next, 0, 0, 0, "");
          break;
        case "format":
          next = "cmd " + cur;
          Store.format(next, cur);
          break;
        case "insert":
          next = cur + "!";
          Store.append(cur, next, "!", cur.length());
          break;
        default:
          next = cur + "|" + cur;
          Store.append(cur, next, cur, cur.length());
      }
      cur = next;
      assertTrue(Store.isTainted(cur), "taint lost at step " + i + " (" + op + ")");
    }
    List<Range> slices = Store.ranges(cur);
    assertTrue(slices.size() >= 1, "the final value has no slices");
    for (Range r : slices) {
      assertEquals("http.parameter:q", r.getSource(), "the slices name the source");
    }
    // Provenance follows the CARRIER of each op, not blind `a`, so the path reaches the source
    // rather than stopping at the first clean-prefix concatenation.
    List<Provenance.Step> path = Store.provenance(cur);
    assertTrue(path.size() >= 50, "the path is the whole walk, got " + Provenance.format(path));
    assertEquals(OpKind.KEEP, path.get(0).getKind(), "it starts at the source's KEEP");
  }

  /**
   * Memory: a chain of N appends must not pin every intermediate text. The values are the
   * application's; the store keeps the shape graph, not the strings.
   */
  @Test
  void aLongMorphChainDoesNotPinEveryIntermediateText() {
    String cur = "abc";
    Store.tag(cur, "p");
    int n = 20_000;
    long started = System.nanoTime();
    for (int i = 0; i < n; i++) {
      String next = cur + "x";
      Store.append(cur, next, "x", cur.length());
      cur = next;
    }
    // A linear append loop must stay linear. A per-append O(live) diagnostic (CellPool.size()
    // walking the whole tracked set for maxCells) made this loop quadratic: measured 354 s and
    // still running before it was killed, against 0.23 s once the gauge went O(1).
    long millis = (System.nanoTime() - started) / 1_000_000;
    assertTrue(millis < 5_000, "20k appends took " + millis + " ms; the store went quadratic");
    // The final text is held; the intermediates are not. Their sum would be ~191 MB at n=20k.
    Runtime runtime = Runtime.getRuntime();
    System.gc();
    long heap = runtime.totalMemory() - runtime.freeMemory();
    assertTrue(heap < 60L * 1024 * 1024,
        "the intermediate texts were pinned: heap=" + heap / 1048576 + " MB");
    assertNotNull(Store.cellOf(cur), "the final shape is still indexed");
    assertEquals(1, Store.ranges(cur).size(), "the source's slice still expands");
  }

  /** The repeated-append shape collapses to a repeat node rather than one cell per iteration. */
  @Test
  void aRepeatedAppendLoopCollapsesAndStillExpands() {
    String q = "1 OR 1=1";
    Store.tag(q, "http.parameter:q");
    String acc = q;
    for (int i = 0; i < 100; i++) {
      String next = acc + q;                    // the SAME part every iteration
      Store.append(acc, next, q, acc.length());
      acc = next;
    }
    Cell tail = Store.cellOf(acc);
    assertEquals(OpKind.REPEAT, tail.op.kind, "the loop must collapse to one node: " + tail.op);
    List<String> slices = render(Store.ranges(acc));
    assertTrue(slices.size() >= 1, "the collapsed chain still expands");
    for (String s : slices) {
      assertTrue(s.endsWith(":http.parameter:q"), "slice names the source: " + s);
    }
  }
}
