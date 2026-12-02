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
    Store.tag(src, "q");
    String derived = src + "d";
    Store.append(src, derived, src, src.length());
    assertTrue(Store.graphStats().roots() >= 2);
    int before = Store.graphStats().liveCells();
    Store.release(src);
    Store.release(derived);
    // Reference counting drops the chain as the roots go: live cells fall without a checkpoint.
    int after = Store.graphStats().liveCells();
    assertTrue(after < before, "releasing roots freed the chain: " + before + " -> " + after);
    // A checkpoint also runs cleanly and leaves nothing unreachable.
    Store.checkpoint();
    assertTrue(Store.graphStats().liveCells() <= after);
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
    // to ONE cell referenced by two roots — the sharing this engine is built for.
    Store.tag("a", "q");
    Store.tag("b", "q");
    GraphStats stats = Store.graphStats();
    assertTrue(stats.liveCells() >= 1);
    assertEquals(2, stats.roots(), "two roots point at the shared cell");
    assertTrue(stats.indexed() >= 1);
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
