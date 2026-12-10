package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Performance guardrails: each assertion fails the build if the store regresses past the budget.
 * Thresholds are deliberately loose multiples of the measured baseline so CI jitter does not flap.
 */
class PerformanceGuardrailTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aTagIsCheapEnough() {
    int n = 20000;
    for (int i = 0; i < 1000; i++) {
      Store.tag("warm" + i, "p"); // warm the JIT
    }
    long t0 = System.nanoTime();
    for (int i = 0; i < n; i++) {
      Store.tag("v" + i, "p" + (i & 63));
    }
    long t1 = System.nanoTime();
    double perOp = (t1 - t0) / (double) n;
    System.out.printf("[perf] tag avg %.0f ns%n", perOp);
    assertTrue(perOp < 5000.0, "a tag (int) costs < 5µs, was " + perOp + " ns");
  }

  @Test
  void twentyThousandAppendsFitTheBudget() {
    // A StringBuilder is the realistic shape (the JDK advice sees append, not repeated String
    // concatenation, whose O(n^2) copying would dominate the measurement, not the store).
    //
    // Best of three: this machine hosts many concurrent sessions, and a single run's wall clock
    // carries their scheduling noise. A genuine regression costs every run its budget, so the
    // minimum still fails the build while a one-off stall does not.
    long best = Long.MAX_VALUE;
    boolean tainted = false;
    for (int run = 0; run < 3; run++) {
      String q = "q";
      Store.tag(q, "q");
      String base = "base";
      String acc = base;
      long t0 = System.nanoTime();
      for (int i = 0; i < 20000; i++) {
        String next = i == 0 ? base + q : acc + q;
        Store.append(acc, next, q, acc.length());
        acc = next;
      }
      long t1 = System.nanoTime();
      best = Math.min(best, t1 - t0);
      tainted = Store.isTainted(acc);
    }
    System.out.printf("[perf] 20000 appends best-of-3 %.1f ms%n", best / 1e6);
    // The final value is bound by its own object; assert on that same reference.
    assertTrue(tainted);
    assertTrue(best < 700_000_000L, "20000 appends under 700ms, best was " + best / 1e6 + "ms");
  }

  @Test
  void expandingAThousandSliceValueIsFast() {
    // A value whose expansion produces up to MAX_SLICES spans; expand repeatedly via a distinct cell.
    String acc = "";
    for (int i = 0; i < 2000; i++) {
      String part = "x" + (i & 63);
      Store.tag(part, "p" + (i & 63));
      String next = acc + part;
      Store.append(acc, next, part, acc.length());
      acc = next;
    }
    List<Range> first = Store.ranges(acc);
    long t0 = System.nanoTime();
    for (int i = 0; i < 1000; i++) {
      Store.ranges(acc); // cache hit path
    }
    long t1 = System.nanoTime();
    double perMs = (t1 - t0) / 1e6 / 1000.0;
    System.out.printf("[perf] cached ranges %.3f ms/call, spans=%d%n", perMs, first.size());
    assertTrue(perMs < 0.05, "a cached expansion is < 0.05ms, was " + perMs + "ms");
    assertTrue(first.size() <= TaintGraph.MAX_SLICES);
  }

  @Test
  void graphStatsIsConstantTime() {
    for (int i = 0; i < 5000; i++) {
      Store.tag("g" + i, "p" + (i & 31));
    }
    long t0 = System.nanoTime();
    for (int i = 0; i < 10000; i++) {
      Store.graphStats();
    }
    long t1 = System.nanoTime();
    double perOp = (t1 - t0) / 1e6 / 10000.0;
    System.out.printf("[perf] graphStats %.4f ms/call%n", perOp);
    assertTrue(perOp < 0.05, "graphStats is cheap, was " + perOp + "ms");
  }

  @Test
  void manyScopesDoNotAccumulate() {
    Runtime rt = Runtime.getRuntime();
    long base = rt.totalMemory() - rt.freeMemory();
    for (int s = 0; s < 50; s++) {
      Store.openScope();
      String acc = "b";
      for (int i = 0; i < 300; i++) {
        String p = "x" + (i & 31);
        Store.tag(p, "p" + (i & 31));
        String next = acc + p;
        Store.append(acc, next, p, acc.length());
        acc = next;
      }
      Store.closeScope();
    }
    Store.openScope();
    System.gc();
    long after = rt.totalMemory() - rt.freeMemory();
    long deltaMb = (after - base) / (1024 * 1024);
    System.out.printf("[perf] 50 scopes memory delta %d MB%n", deltaMb);
    assertTrue(deltaMb < 5, "50 requests add < 5MB, was " + deltaMb + "MB");
  }
}
