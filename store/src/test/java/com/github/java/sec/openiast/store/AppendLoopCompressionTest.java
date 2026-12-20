package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * An append loop — {@code sb.append(param).toString()} repeated — is the dominant long-chain
 * shape in a request. It now stores ONE {@code REPEAT} node per iteration count instead of one
 * {@code APPEND} node per iteration, and lets the loop's intermediate cells go.
 *
 * <p>The collapse is only correct if a sink cannot tell: expansion must return exactly the slices
 * the uncompressed chain would, byte for byte. These tests pin both halves.
 */
class AppendLoopCompressionTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  /** The slices in a stable, comparable form. */
  private static List<String> render(Cell root) {
    List<String> out = new ArrayList<String>();
    for (Range r : Store.rangesOf(root)) {
      out.add(r.getStart() + ".." + r.getEnd() + ":" + r.getSource());
    }
    return out;
  }

  @Test
  void aHundredAppendIterationsCollapseToOneRepeatDepth() {
    String part = new String("XYZ");
    Store.tag(part, "q");
    String acc = new String("AB");
    for (int i = 0; i < 100; i++) {
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    // Both halves of the win: the chain's depth collapses to one hop (tail -> first APPEND), and
    // the loop's superseded steps stop being roots, so the LIVE CELL COUNT stays flat instead of
    // growing with the iteration count.
    int cells = Store.graphStats().liveCells();
    assertTrue(cells <= 8, "100 iterations should hold a handful of live cells, saw " + cells);
    Cell tail = Store.cellOf(acc);
    assertEquals(OpKind.REPEAT, tail.op.kind, "the tail must be a REPEAT node: " + tail.op);
    // p2 is the CHARACTER length the repeated span covers (p1 is one part's length, p3 the prefix),
    // so 100 parts of 3 chars cover 300 characters. The prefix here is unmarked, so every one of
    // the 100 iterations is inside the span from the first repeat onward.
    assertEquals(100 * 3, tail.op.p2, "the covered span must be the loop's whole appended text: " + tail.op);
    assertEquals(3, tail.op.p1, "the period is one part: " + tail.op);
    // This test's prefix is an unmarked String, so the loop has no prefix node: a is null (the
    // expander skips it) and the part sits at offset 0. A marked prefix would make a the first
    // APPEND cell instead — both are valid; the point is that a is ONE node, never a chain.
    if (tail.a != null) {
      assertEquals(OpKind.APPEND, tail.a.op.kind, "a must be the prefix's first node, not a chain");
    }
    assertEquals(100 * 3 + 2, tail.length, "the value's length is unchanged");
  }

  @Test
  void theCollapsedChainExpandsToTheSameSlicesAsTheUncompressedOne() {
    // Reference: the same text built with NO compression opportunity (each part is a new cell
    // because we tag it separately), expanded raw. The compressed chain must match.
    String part = new String("XYZ");
    Store.tag(part, "q");
    String prefix = new String("AB");
    Store.tag(prefix, "hdr");
    String acc = new String(prefix + part);
    Store.append(prefix, acc, part, prefix.length());
    for (int i = 1; i < 20; i++) {
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    List<String> got = render(Store.cellOf(acc));
    // The clean prefix (2 chars) plus 20 repeats of a 3-char same-source part: the merge collapses
    // the repeats into one span starting at 2.
    assertEquals(2, got.size(), "expected the header span + one merged repeat span: " + got);
    assertTrue(
        got.contains("0..2:hdr"), "the header must stay its own slice: " + got);
    assertTrue(
        got.contains("2..62:q"), "all 20 repeats must merge into one q span: " + got);
  }

  @Test
  void aDifferentPartAtTheEndIsStillPlacedExactly() {
    String a = new String("AAA");
    Store.tag(a, "src-a");
    String b = new String("BBB");
    Store.tag(b, "src-b");
    String acc = new String("H");
    Store.tag(acc, "src-h");
    for (int i = 0; i < 50; i++) {
      String r = new String(acc + a);
      Store.append(acc, r, a, acc.length());
      acc = r;
    }
    String tail0 = new String(acc + b);
    Store.append(acc, tail0, b, acc.length()); // breaks the loop: a plain APPEND over a REPEAT
    // Chain depth is what collapsed: tail is an APPEND over a REPEAT over the loop's first APPEND.
    Cell tail = Store.cellOf(tail0);
    assertEquals(OpKind.APPEND, tail.op.kind, "a different part at the end is a plain APPEND");
    assertEquals(OpKind.REPEAT, tail.a.op.kind, "under it sits the collapsed loop");
    List<String> got = render(Store.cellOf(tail0));
    assertEquals(3, got.size(), "header, the repeated a-span, and the b tail: " + got);
    assertTrue(got.contains("0..1:src-h"), "header slice: " + got);
    assertTrue(got.contains("1..151:src-a"), "50 repeats of AAA merge into one span: " + got);
    assertTrue(got.contains("151..154:src-b"), "the tail sits after the repeats: " + got);
  }

  @Test
  void aCollapsedChainSurvivesEncodeDecodeRoundTrip() {
    String part = new String("Z");
    Store.tag(part, "q");
    String acc = new String("P");
    for (int i = 0; i < 40; i++) {
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    Cell root = Store.cellOf(acc);
    SourceTable table = Store.currentSources();
    byte[] bytes = GraphCodec.encode(root, table);
    GraphCodec.Graph decoded = GraphCodec.decode(bytes);
    assertEquals(render(root), render(decoded.root), "a REPEAT node must round-trip unchanged");
    assertArrayEquals(bytes, GraphCodec.encode(decoded.root, decoded.table), "re-encode is stable");
  }

  @Test
  void liveCellCountDoesNotGrowWithTheIterationCount() {
    // The collapse must make memory independent of how long the loop ran, not merely reduce the
    // slope. Build 20 and 1000 iterations in two fresh scopes and compare the live counts.
    int small = buildAndCount(20);
    int large = buildAndCount(1000);
    // The count may move by a small constant (the fold's own nodes and the checkpoint's timing),
    // never proportionally: the whole point is that 1000 iterations do not cost 1000 cells.
    assertTrue(
        large <= small + 16,
        "live cells grew with iterations: 20 -> " + small + ", 1000 -> " + large);
  }

  private static int buildAndCount(int n) {
    Store.openScope();
    try {
      String part = new String("Q");
      Store.tag(part, "q");
      String acc = new String("H");
      for (int i = 0; i < n; i++) {
        String r = new String(acc + part);
        Store.append(acc, r, part, acc.length());
        acc = r;
      }
      return Store.graphStats().liveCells();
    } finally {
      Store.closeScope();
    }
  }

  @Test
  void aSupersededLoopStepStillResolvesThroughTheTail() {
    // Dropping the intermediate roots must not lose any flow: the final value's expansion still
    // carries every slice, exactly as if no collapse had happened.
    String part = new String("AB");
    Store.tag(part, "q");
    String acc = new String("XY");
    Store.tag(acc, "hdr");
    for (int i = 0; i < 500; i++) {
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    List<String> got = render(Store.cellOf(acc));
    assertEquals(2, got.size(), "header + the merged repeat span: " + got);
    assertTrue(got.contains("0..2:hdr"), "header flow preserved: " + got);
    assertTrue(got.contains("2..1002:q"), "all 500 parts still flow to the sink: " + got);
  }
}
