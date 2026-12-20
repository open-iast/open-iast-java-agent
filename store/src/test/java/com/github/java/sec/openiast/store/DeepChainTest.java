package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A string that went through hundreds of operations: the "many dependency links" shape.
 *
 * <p>Two properties matter and neither had a test:
 *
 * <ol>
 *   <li><b>Linear, not explosive.</b> Every operation adds one node; expanding a 1000-operation
 *       chain visits a number of nodes proportional to the chain, not exponential in it.
 *   <li><b>The latest part is never dropped.</b> A long string is built by appending over time, and
 *       the last appended part is where a payload usually lands. When the slice budget is full, the
 *       store must keep the newest slices, not only the widest ones.
 * </ol>
 */
class DeepChainTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  /** Build a string by appending {@code n} distinct, equally wide marked parts. */
  private static String appendParts(int n, int width) {
    String acc = new String("S");
    Store.tag(acc, "src-0");
    int len = acc.length();
    for (int i = 1; i <= n; i++) {
      String p = new String(pad(i, width));
      Store.tag(p, "part-" + i);
      String result = new String(acc + p);
      Store.append(acc, result, p, len);
      acc = result;
      len += p.length();
    }
    return acc;
  }

  /** A fixed-width part name so every slice has the same length. */
  private static String pad(int i, int width) {
    StringBuilder b = new StringBuilder("P");
    for (int k = String.valueOf(i).length(); k < width - 1; k++) {
      b.append('0');
    }
    return b.append(i).toString();
  }

  @Test
  void aThousandOperationsStayLinear() {
    String acc = appendParts(1000, 8);
    // One node per value plus one per distinct part is linear; the graph must not have silently
    // materialised every intermediate range list (that is the quadratic model this engine replaced).
    int cells = Store.graphStats().liveCells();
    assertTrue(cells <= 3000, "1000 parts should materialise on the order of 1000-3000 cells, saw " + cells);
    long started = System.nanoTime();
    List<Range> ranges = Store.rangesOf(Store.cellOf(acc));
    long micros = (System.nanoTime() - started) / 1000;
    assertNotNull(ranges);
    // Generous absolute bound: 1000 operations expand in well under 10 ms on any normal machine.
    assertTrue(micros < 10_000, "expanding a 1000-part chain took " + micros + " us");
  }

  @Test
  void theLatestAppendedPartSurvivesTheSliceBudget() {
    // 300 equal-width parts fill the 64-slice cap; the newest part must still be reported.
    String acc = appendParts(300, 8);
    List<Range> ranges = Store.rangesOf(Store.cellOf(acc));
    assertEquals(TaintGraph.MAX_SLICES, ranges.size(), "the budget is still enforced");
    boolean newest = false;
    for (Range r : ranges) {
      if (r.getSource().equals("part-300")) {
        newest = true;
      }
    }
    assertTrue(newest, "the last appended part (where the payload is) was dropped by the cap");
  }

  @Test
  void slicesNeverPointOutsideTheValue() {
    String acc = appendParts(400, 8);
    int length = Store.cellOf(acc).length;
    for (Range r : Store.rangesOf(Store.cellOf(acc))) {
      assertTrue(r.getStart() >= 0 && r.getEnd() <= length, "slice outside the value: " + r);
    }
  }
}
