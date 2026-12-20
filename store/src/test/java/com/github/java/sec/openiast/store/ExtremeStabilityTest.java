package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Random;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Extreme inputs: each case is a shape an attacker (or a batch job) can build cheaply and that
 * used to be able to crash or hang the store. Sizes are the largest that stay inside the surefire
 * heap; the probe runs used the full values.
 */
class ExtremeStabilityTest {

  @BeforeEach
  void open() {
    Store.openScope();
    Store.setValueCap(0);
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  /** A chain far deeper than any stack: expansion must fold, not overflow. */
  @Test
  void aTwoHundredThousandAppendChainExpands() {
    String cur = "a";
    Store.tag(cur, "p");
    for (int i = 0; i < 200_000; i++) {
      String next = "d" + (i & 15);
      Store.append(cur, next, "x", 1);
      cur = next;
    }
    assertTrue(Store.ranges(cur).size() >= 1);
  }

  /** An earlier cell must never observe a later field write (cells are immutable). */
  @Test
  void aFieldWriteDoesNotMutateAnyEarlierShapeAcrossManyWrites() {
    Object bean = new Object();
    Store.tag(bean, "p");
    String first = "first";
    Store.tag(first, "q");
    Store.writeField(bean, "f0", Store.cellOf(first));
    Cell afterFirst = Store.cellOf(bean);
    for (int i = 1; i < 2_000; i++) {
      String v = "v" + i;
      Store.tag(v, "q");
      Store.writeField(bean, "f" + i, Store.cellOf(v));
    }
    assertEquals(1, afterFirst.fieldTable.size(), "the first shape still sees one field");
    assertEquals(2_000, Store.cellOf(bean).fieldTable.size(), "the latest shape sees all fields");
  }

  /** A snapshot of a deep chain rebuilds iteratively (it used to overflow at 50k). */
  @Test
  void snapshotOfAFiftyThousandChainRestores() {
    String cur = "a";
    Store.tag(cur, "p");
    for (int i = 0; i < 50_000; i++) {
      String next = "d" + (i & 15);
      Store.append(cur, next, "x", 1);
      cur = next;
    }
    Object snap = Store.snapshot();
    Store.closeScope();
    Store.openScope();
    Store.setValueCap(0);
    Store.restore(snap);
    assertTrue(Store.trackedValues() >= 1, "the snapshot came back");
  }

  /** A cross-process export of a deep chain walks with an explicit stack (used to overflow at 20k). */
  @Test
  void codecRoundTripsATwentyThousandChain() {
    String cur = "a";
    Store.tag(cur, "p");
    for (int i = 0; i < 20_000; i++) {
      String next = "d" + (i & 15);
      Store.append(cur, next, "x", 1);
      cur = next;
    }
    byte[] bytes = GraphCodec.encode(Store.cellOf(cur), Store.currentSources());
    GraphCodec.Graph graph = GraphCodec.decode(bytes);
    assertNotNull(graph);
    assertNotNull(graph.root);
  }

  /** A value tagged from 20k sources, and a chain where every append adds one. */
  @Test
  void wideSourcesAndAWideSourceChain() {
    String v = "victim";
    for (int i = 0; i < 20_000; i++) {
      Store.tag(v, "src" + i);
    }
    assertTrue(Store.ranges(v).size() >= 1);

    String cur = "";
    for (int i = 0; i < 2_000; i++) {
      String part = "s" + i;
      Store.tag(part, "p" + i);
      String next = "r" + (i & 15);
      Store.append(cur, next, part, 1);
      cur = next;
    }
    assertTrue(Store.ranges(cur).size() >= 1);
  }

  /** Random ops: the graph stays consistent and a checkpoint from the roots empties it. */
  @Test
  void aRandomGraphThirtyThousandOpsIsCoherent() {
    Random rnd = new Random(7);
    String cur = "root";
    Store.tag(cur, "p");
    for (int i = 0; i < 30_000; i++) {
      String next = "n" + i;
      switch (rnd.nextInt(6)) {
        case 0:
          Store.tag(next, "p" + rnd.nextInt(100));
          break;
        case 1:
          Store.append(cur, next, "x" + (i & 7), rnd.nextInt(Math.max(1, Math.min(i, 50)) + 1));
          break;
        case 2:
          Store.subset(cur, next, 0, Math.max(1, i % 40));
          break;
        default:
          Store.append(cur, next, "y", 1);
      }
      if (i % 3 == 0) {
        cur = next;
      }
    }
    assertTrue(Store.ranges(cur).size() >= 1);
    Store.releaseScopeRoots();
    Store.checkpoint();
    assertEquals(0, Store.trackedValues());
  }

  /** One cell referenced by 50k parents: an inbound fan-in, then release. */
  @Test
  void oneChildWithFiftyThousandParents() {
    String child = "child";
    Store.tag(child, "p");
    String lastParent = null;
    for (int i = 0; i < 50_000; i++) {
      String parent = "parent" + i;
      Store.append(child, parent, "x", 1);
      lastParent = parent;
    }
    assertTrue(Store.ranges(lastParent).size() >= 1);
    Store.release(child);
    Store.checkpoint();
    assertTrue(Store.graphStats().liveCells() >= 0);
  }

  /** A 30M-character value costs one cell (content is not copied). */
  @Test
  void aThirtyMegabyteValueCostsOneCell() {
    String big = new String(new char[30_000_000]).replace('\0', 'x');
    Store.tag(big, "http.body");
    Cell cell = Store.cellOf(big);
    assertEquals(30_000_000, cell.length);
    assertTrue(Store.ranges(big).size() >= 1);
  }

  /** Back-to-back put/remove churn across growth boundaries: no leak, no hole. */
  @Test
  void tableGrowthAndRemoveChurnLeavesNoLeak() {
    for (int round = 0; round < 10; round++) {
      int n = (round % 2 == 0) ? 2_000 : 200;
      ArrayList<String> tagged = new ArrayList<String>(n);
      for (int i = 0; i < n; i++) {
        String v = "v" + i + "-" + round;
        Store.tag(v, "p");
        tagged.add(v);
      }
      for (String v : tagged) {
        Store.forget(v);
      }
    }
    // forget drops the value from BOTH tiers; a leftover must be zero.
    assertEquals(0, Store.trackedValues(), "both tiers were cleared");
  }

  /** The cap boundary: a new value at the cap is refused, an existing one keeps updating. */
  @Test
  void theCapRefusesOnlyNewValues() {
    Store.setValueCap(1_000);
    ArrayList<String> tagged = new ArrayList<String>(1_000);
    for (int i = 0; i < 1_000; i++) {
      String v = "v" + i;
      Store.tag(v, "p");
      tagged.add(v);
    }
    assertEquals(1_000, Store.trackedValues());
    Store.tag("v1000", "p");
    assertEquals(1_000, Store.trackedValues(), "a new value at the cap is refused");
    Store.tag(tagged.get(0), "p2");
    assertTrue(Store.isTainted(tagged.get(0)), "the same object keeps updating");
  }

  /** Every public entry point tolerates nulls. */
  @Test
  void nullInputsNeverThrow() {
    Store.tag(null, "p");
    Store.tag("v", null);
    Store.append(null, null, null, 0);
    Store.subset(null, null, 0, 0);
    Store.ranges(null);
    Store.cellOf(null);
    Store.provenance(null);
    Store.writeField(null, null, null);
    Store.detach(null);
  }

  /** Shrink (drop everything) and keep using the store: it stays alive and correct. */
  @Test
  void shrinkThenReuse() {
    for (int i = 0; i < 20_000; i++) {
      Store.tag("v" + i, "p" + (i & 15));
    }
    Store.releaseScopeRoots();
    Store.checkpoint();
    String after = "after";
    Store.tag(after, "p");
    assertTrue(Store.isTainted(after));
  }

  /** A structural cycle (a shape whose field references itself): the checkpoint must break it. */
  @Test
  void aStructuralCycleIsReclaimedByTheCheckpoint() {
    Object holder = new Object();
    Store.tag(holder, "p");
    Cell cell = Store.cellOf(holder);
    Store.writeField(holder, "self", cell);   // the holder now references its own shape
    Store.writeField(holder, "other", cell);
    Store.releaseScopeRoots();
    Store.checkpoint();
    assertEquals(0, Store.graphStats().liveCells(), "the cycle is collected");
    assertTrue(Store.aliveCells() >= 0, "the live counter never goes negative");
    Store.openScope();
    assertEquals(0, Store.graphStats().liveCells());
  }

  /**
   * Every deep walk completes on a SMALL caller stack: a request thread in a pool may have less
   * than the default 1 MB, and the taint tier must not be the component that decides a request
   * cannot be cleaned up because its stack is short.
   */
  @Test
  void everyDeepWalkRunsOnATwoHundredFiftySixKilobyteStack() throws Exception {
    runOnSmallStack("checkpoint", () -> {
      String cur = "a";
      Store.tag(cur, "p");
      for (int i = 0; i < 60_000; i++) {
        String nx = "d" + (i & 15);
        Store.append(cur, nx, "x", 1);
        cur = nx;
      }
      Store.release(cur);
      Store.checkpoint();
    });
    runOnSmallStack("release", () -> {
      String cur = "a";
      Store.tag(cur, "p");
      for (int i = 0; i < 60_000; i++) {
        String nx = "d" + (i & 15);
        Store.append(cur, nx, "x", 1);
        cur = nx;
      }
      Store.release(cur);
    });
    runOnSmallStack("restore", () -> {
      String cur = "a";
      Store.tag(cur, "p");
      for (int i = 0; i < 60_000; i++) {
        String nx = "d" + (i & 15);
        Store.append(cur, nx, "x", 1);
        cur = nx;
      }
      Object snap = Store.snapshot();
      Store.closeScope();
      Store.openScope();
      Store.restore(snap);
      Store.closeScope();
    });
    runOnSmallStack("encode", () -> {
      String cur = "a";
      Store.tag(cur, "p");
      for (int i = 0; i < 60_000; i++) {
        String nx = "d" + (i & 15);
        Store.append(cur, nx, "x", 1);
        cur = nx;
      }
      GraphCodec.encode(Store.cellOf(cur), Store.currentSources());
    });
  }

  private static void runOnSmallStack(String label, Runnable body) throws Exception {
    Throwable[] fail = new Throwable[1];
    Thread thread = new Thread(null, () -> {
      Store.openScope();
      Store.setValueCap(0);
      try {
        body.run();
      } catch (Throwable e) {
        fail[0] = e;
      } finally {
        Store.closeScope();
      }
    }, label, 256 * 1024);
    thread.start();
    thread.join();
    if (fail[0] != null) {
      throw new AssertionError(label + " overflowed/ failed on a 256 KB stack", fail[0]);
    }
  }

  /** A nested scopes storm: 30k open/close pairs leave the scope stack consistent. */
  @Test
  void thirtyThousandNestedScopes() {
    for (int i = 0; i < 30_000; i++) {
      Store.openScope();
    }
    Store.tag("x", "p");
    assertTrue(Store.isTainted("x"));
    for (int i = 0; i < 30_000; i++) {
      Store.closeScope();
    }
  }

  /** A 20k-field holder: written linearly, read back by name. */
  @Test
  void aBeanWithTwentyThousandFields() {
    Object bean = new Object();
    Store.tag(bean, "p");
    String shared = "same";
    Store.tag(shared, "q");
    Cell sharedCell = Store.cellOf(shared);
    for (int i = 0; i < 20_000; i++) {
      Store.writeField(bean, "f" + i, sharedCell);
    }
    assertEquals(20_000, Store.fieldNames(bean).size());
    assertNotNull(Store.subtreeField(bean, "f19999"));
  }
}
