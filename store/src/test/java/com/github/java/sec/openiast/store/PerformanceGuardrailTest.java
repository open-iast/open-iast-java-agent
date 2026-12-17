package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Performance guardrails: each assertion fails the build if the store regresses past the budget.
 * Thresholds are deliberately loose multiples of the measured baseline so CI jitter does not flap.
 *
 * <p>Every timing budget below is measured in this thread's <em>CPU</em> time, not wall clock. The
 * machine that runs this build hosts many concurrent agent sessions; a wall-clock measurement
 * carries their scheduling noise (the same 20k appends measured 513–756ms wall while CPU stayed
 * at 463–575ms, and a 1.2µs tag measured 6.8µs wall). CPU time is the honest cost of the store,
 * but it is not noise-free either: under a load average of 28 on 32 cores the same appends cost
 * 547–922ms CPU and the same tag 1.2–2.0µs CPU (cache contention and frequency scaling). The
 * budgets are therefore set at roughly 2.5× the quiet-machine baseline — still an order of
 * magnitude below a real algorithmic regression, above co-tenant noise.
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

  private static ThreadMXBean cpuClock() {
    return ManagementFactory.getThreadMXBean();
  }

  @Test
  void aTagIsCheapEnough() {
    int n = 20000;
    for (int i = 0; i < 1000; i++) {
      Store.tag("warm" + i, "p"); // warm the JIT
    }
    ThreadMXBean threads = cpuClock();
    long cpu0 = threads.getCurrentThreadCpuTime();
    long t0 = System.nanoTime();
    for (int i = 0; i < n; i++) {
      Store.tag("v" + i, "p" + (i & 63));
    }
    long cpu1 = threads.getCurrentThreadCpuTime();
    long t1 = System.nanoTime();
    double perOp = (cpu1 - cpu0) / (double) n;
    System.out.printf(
        "[perf] tag avg %.0f ns CPU (wall %.0f ns)%n", perOp, (t1 - t0) / (double) n);
    assertTrue(perOp < 5000.0, "a tag (int) costs < 5µs CPU, was " + perOp + " ns");
  }

  @Test
  void twentyThousandAppendsFitTheBudget() {
    // A StringBuilder is the realistic shape (the JDK advice sees append, not repeated String
    // concatenation, whose O(n^2) copying would dominate the measurement, not the store).
    //
    // The budget is measured in this thread's CPU time, not wall clock. This machine hosts many
    // concurrent sessions: a wall-clock run carries their scheduling noise (measured 513–756ms
    // for the same work in one batch, while CPU time stayed at 463–575ms). A store regression
    // costs CPU, so CPU time still fails the build; a co-tenant's stall no longer does.
    //
    // Best of three: the first iterations also pay JIT compilation, whose cost alone would
    // otherwise flap a loose budget. A genuine regression costs every run.
    ThreadMXBean threads = ManagementFactory.getThreadMXBean();
    long bestCpu = Long.MAX_VALUE;
    long bestWall = Long.MAX_VALUE;
    boolean tainted = false;
    for (int run = 0; run < 3; run++) {
      String q = "q";
      Store.tag(q, "q");
      String base = "base";
      String acc = base;
      long cpu0 = threads.getCurrentThreadCpuTime();
      long t0 = System.nanoTime();
      for (int i = 0; i < 20000; i++) {
        String next = i == 0 ? base + q : acc + q;
        Store.append(acc, next, q, acc.length());
        acc = next;
      }
      long t1 = System.nanoTime();
      long cpu1 = threads.getCurrentThreadCpuTime();
      bestCpu = Math.min(bestCpu, cpu1 - cpu0);
      bestWall = Math.min(bestWall, t1 - t0);
      tainted = Store.isTainted(acc);
    }
    System.out.printf(
        "[perf] 20000 appends best-of-3 cpu %.1f ms (wall %.1f ms)%n",
        bestCpu / 1e6, bestWall / 1e6);
    // The final value is bound by its own object; assert on that same reference.
    assertTrue(tainted);
    assertTrue(bestCpu < 1_500_000_000L, "20000 appends under 1.5s CPU, best was " + bestCpu / 1e6 + "ms");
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
    ThreadMXBean threads = cpuClock();
    long cpu0 = threads.getCurrentThreadCpuTime();
    for (int i = 0; i < 1000; i++) {
      Store.ranges(acc); // cache hit path
    }
    long cpu1 = threads.getCurrentThreadCpuTime();
    double perMs = (cpu1 - cpu0) / 1e6 / 1000.0;
    System.out.printf("[perf] cached ranges %.3f ms/call CPU, spans=%d%n", perMs, first.size());
    assertTrue(perMs < 0.05, "a cached expansion is < 0.05ms CPU, was " + perMs + "ms");
    assertTrue(first.size() <= TaintGraph.MAX_SLICES);
  }

  @Test
  void graphStatsIsConstantTime() {
    for (int i = 0; i < 5000; i++) {
      Store.tag("g" + i, "p" + (i & 31));
    }
    ThreadMXBean threads = cpuClock();
    long cpu0 = threads.getCurrentThreadCpuTime();
    for (int i = 0; i < 10000; i++) {
      Store.graphStats();
    }
    long cpu1 = threads.getCurrentThreadCpuTime();
    double perOp = (cpu1 - cpu0) / 1e6 / 10000.0;
    System.out.printf("[perf] graphStats %.4f ms/call CPU%n", perOp);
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
