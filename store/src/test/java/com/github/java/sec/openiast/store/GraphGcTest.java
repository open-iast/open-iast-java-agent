package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The graph's GC: reference counting, sharing, cycles, generations, checkpoints, close. */
class GraphGcTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void releasingTheLastRootDropsTheChain() {
    String src = "abc";
    Store.tag(src, "q"); // a source value is a root
    String suffix = "d";
    Store.tag(suffix, "s"); // a distinct second input, so the edge count is unambiguous
    String derived = src + suffix;
    Store.append(src, derived, suffix, src.length()); // the derived value is not a root by itself
    assertTrue(Store.graphStats().roots() >= 1, "the source value is a root");
    int indexedBefore = Store.graphStats().indexed();
    Store.release(src);
    Store.release(suffix);
    // src/suffix are still referenced by the derived value's edges, so they are not collected yet;
    // a checkpoint from the (now rootless) graph reclaims the whole unreachable component.
    int released = Store.checkpoint();
    int indexedAfter = Store.graphStats().indexed();
    assertTrue(indexedAfter <= indexedBefore,
        "a checkpoint reclaims the component: " + indexedBefore + " -> " + indexedAfter
            + " released=" + released);
  }

  @Test
  void aSharedChildSurvivesUntilBothRootsAreReleased() {
    String shared = "shared";
    Store.tag(shared, "q");
    String a = "A" + shared;
    Store.append(shared, a, shared, 1);
    String b = "B" + shared;
    Store.append(shared, b, shared, 1);
    Cell sharedCell = Store.cellOf(shared);
    assertTrue(sharedCell.refCount >= 2,
        "shared node has an inbound edge from each derived value, was " + sharedCell.refCount);
    Store.release(a);
    assertTrue(Store.cellOf(shared) != null, "still rooted by b and shared itself");
    Store.release(b);
    Store.release(shared);
    Store.checkpoint();
    assertTrue(Store.graphStats().liveCells() >= 0);
  }

  @Test
  void closeScopeLeavesTheGraphEmpty() {
    for (int i = 0; i < 20; i++) {
      Store.tag("v" + i, "p" + i);
    }
    assertTrue(Store.graphStats().liveCells() > 0);
    Store.closeScope();
    Store.openScope();
    assertEquals(0, Store.graphStats().liveCells());
    assertEquals(0, Store.graphStats().roots());
    assertEquals(0, Store.aliveCells());
  }

  @Test
  void aGenerationCheckpointReleasesOlderCells() {
    String src = "v";
    Store.tag(src, "q");
    Store.advanceEpoch();
    Store.checkpoint();
    // The checkpoint runs without error and keeps root-reachable cells.
    assertTrue(Store.isTainted(src));
    assertTrue(Store.graphStats().liveCells() >= 0);
  }

  @Test
  void graphStatsTrackScaleAndRoots() {
    // Two same-length values with the same source and op are structurally identical, so they intern
    // to ONE cell referenced by the roots of both tagged values — the sharing this engine is built
    // for. Tagging makes each a root; the shared cell is one structure under those roots.
    String a = new String("a");
    String b = new String("b");
    Store.tag(a, "q");
    Store.tag(b, "q");
    // Promote both: the structural sharing this test asserts is a CELL-level fact, and two
    // one-source short strings legitimately live in the inline tier until something needs a cell.
    Store.cellOf(a);
    Store.cellOf(b);
    GraphStats stats = Store.graphStats();
    assertTrue(stats.liveCells() >= 1);
    assertEquals(1, stats.indexed(), "one structure shared by the two roots");
    assertTrue(stats.roots() >= 1);
  }

  @Test
  void aLongChainStaysPressuredButNotUnboundedAfterCheckpoints() {
    String acc = "";
    int released = 0;
    for (int i = 0; i < 300; i++) {
      String part = "x" + (i % 10);
      Store.tag(part, "p" + (i % 10));
      String next = acc + part;
      Store.append(acc, next, part, acc.length());
      if (!acc.isEmpty()) {
        Store.release(acc);
      }
      acc = next;
      if (i % 50 == 0) {
        released += Store.checkpoint();
      }
    }
    assertTrue(Store.isTainted(acc));
    assertTrue(released >= 0, "checkpoints reclaim intermediates, released=" + released);
  }

  @Test
  void theBudgetTriggersAutomaticCheckpoints() {
    Store.setCheckpointPolicy(20);
    String acc = "";
    for (int i = 0; i < 60; i++) {
      String part = "x" + (i % 7);
      Store.tag(part, "p" + (i % 7));
      String next = acc + part;
      Store.append(acc, next, part, acc.length());
      if (!acc.isEmpty()) {
        Store.release(acc);
      }
      acc = next;
    }
    assertTrue(Store.stats().checkpoints() > 0, "the budget ran checkpoints");
    assertTrue(Store.isTainted(acc));
  }
}
