package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * An alternating append loop — {@code acc + id + name + id + name …} — folds into ONE whole-cycle
 * REPEAT whose child a is the prefix and child b the cycle unit.
 *
 * <p>The contract has two halves and both are pinned here: the fold must ENGAGE (one node, not one
 * per iteration), and its expansion must be byte-for-byte what the uncompressed chain would
 * produce. The uncompressed reference lives in another process (the fold switch is a
 * {@code static final} read once); these tests compare against a chain built so no cycle can be
 * recognised (a distinct part cell every iteration).
 */
class AlternatingLoopTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  private static List<String> render(Cell root) {
    List<String> out = new ArrayList<String>();
    for (Range r : Store.rangesOf(root)) {
      out.add(r.getStart() + ".." + r.getEnd() + ":" + r.getSource());
    }
    return out;
  }

  /** Build an alternating loop over two sources with a tagged header. */
  private static String alternate(int n, String id, String name, String header) {
    Store.tag(id, "param-id");
    Store.tag(name, "param-name");
    if (header != null) {
      Store.tag(header, "hdr");
    }
    String acc = header == null ? new String("") : header;
    for (int i = 0; i < n; i++) {
      String part = (i % 2 == 0) ? id : name;
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    return acc;
  }

  @Test
  void anAlternatingLoopFoldsIntoOneWholeCycleRepeat() {
    String id = new String("42");
    String name = new String("bob");
    String acc = alternate(20, id, name, new String("Q="));
    Cell cell = Store.cellOf(acc);
    assertEquals(OpKind.REPEAT, cell.op.kind, "the chain must fold: " + cell.op);
    assertEquals(5, cell.op.p1, "the period is the two-part cycle's length (2 + 3)");
    assertEquals(2, cell.op.p3, "the prefix is the header (\"Q=\" is 2 chars): " + cell.op);
    assertEquals(cell.length, cell.op.p3 + cell.op.p2, "prefix + covered span is the whole value");
    // The unit is the cycle: an APPEND chain over a seed.
    assertTrue(cell.b != null && cell.b.op.kind == OpKind.APPEND, "child b is the cycle unit");
  }

  @Test
  void aThousandStepsStayOneNode() {
    String id = new String("42");
    String name = new String("bob");
    String acc = alternate(1000, id, name, new String("Q="));
    assertEquals(2502, Store.cellOf(acc).length, "2 + 500*2 + 500*3");
    assertEquals(OpKind.REPEAT, Store.cellOf(acc).op.kind, "still ONE node at 1000 steps");
    // The whole point: a loop does not cost a node per iteration.
    assertTrue(
        Store.graphStats().liveCells() <= 16,
        "1000 alternating steps must stay a handful of cells, saw "
            + Store.graphStats().liveCells());
  }

  @Test
  void theFoldedSlicesMatchTheUnfoldedChain() {
    // Reference: a distinct part cell every iteration, so no cycle can be recognised; the same
    // text and the same sources. Slices must be identical.
    String id = new String("42");
    String name = new String("bob");
    String folded = alternate(20, id, name, new String("Q="));
    List<String> got = render(Store.cellOf(folded));
    Store.closeScope();

    Store.openScope();
    String acc = new String("Q=");
    Store.tag(acc, "hdr");
    for (int i = 0; i < 20; i++) {
      String part = new String(i % 2 == 0 ? "42" : "bob");
      Store.tag(part, i % 2 == 0 ? "param-id" : "param-name");
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    List<String> want = render(Store.cellOf(acc));
    assertEquals(
        want, got,
        "the folded chain and the per-iteration chain must expand identically ("
            + got.size() + " vs " + want.size() + " slices)");
  }

  @Test
  void aThreeStepCycleAlsoFolds() {
    String a = new String("A");
    String b = new String("BB");
    String c = new String("CCC");
    Store.tag(a, "p-a");
    Store.tag(b, "p-b");
    Store.tag(c, "p-c");
    String acc = new String("");
    for (int i = 0; i < 30; i++) {
      String part = (i % 3 == 0) ? a : (i % 3 == 1) ? b : c;
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    assertEquals(OpKind.REPEAT, Store.cellOf(acc).op.kind, "a three-part cycle must fold");
    assertEquals(6, Store.cellOf(acc).op.p1, "period 1 + 2 + 3");
    assertTrue(
        Store.graphStats().liveCells() <= 16,
        "30 three-part steps must stay a handful of cells, saw "
            + Store.graphStats().liveCells());
  }
}
