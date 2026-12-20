package com.github.java.sec.openiast.store.extreme;

import com.github.java.sec.openiast.store.*;
import java.util.*;

/** A probe, not a test: each extreme case runs and reports pass/fail plus what it took. */
public class ExtremeProbe {

  static String time(long t0) { return String.format("%.0f ms", (System.nanoTime() - t0) / 1e6); }

  static void run(String name, Runnable body) {
    Store.openScope();
    Store.setValueCap(0);
    long t0 = System.nanoTime();
    try {
      body.run();
      System.out.println("PASS " + name + "  (" + time(t0) + ")");
    } catch (Throwable e) {
      System.out.println("FAIL " + name + "  " + e.getClass().getSimpleName() + ": "
          + (e.getMessage() == null ? "" : e.getMessage().substring(0, Math.min(120, e.getMessage().length())))
          + "  (" + time(t0) + ")");
    } finally {
      try { Store.closeScope(); } catch (Throwable ignored) { }
    }
  }

  public static void main(String[] a) {
    // 1. A chain far deeper than the stack: 200k appends.
    run("deep-chain-200k", () -> {
      String cur = "a"; Store.tag(cur, "p");
      for (int i = 0; i < 200_000; i++) { String next = "d" + (i & 15); Store.append(cur, next, "x", 1); cur = next; }
      int n = Store.ranges(cur).size();
      if (n < 1) throw new IllegalStateException("no slices");
    });

    // 2. A chain dropped by the GC from a shallower stack than it was built on.
    run("deep-chain-release-other-thread", () -> {
      String head = "a"; Store.tag(head, "p");
      String cur = head;
      for (int i = 0; i < 100_000; i++) { String next = "d" + (i & 15); Store.append(cur, next, "x", 1); cur = next; }
      final String tail = cur;
      final String source = head;
      Thread t = new Thread(() -> { Store.release(source); Store.release(tail); Store.checkpoint(); });
      t.start();
      try { t.join(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    });

    // 3. Equivalent-but-not-identical key churn on the compact table.
    run("identity-table-churn", () -> {
      for (int i = 0; i < 200_000; i++) {
        Object k = new Object();
        Store.tag(k, "p" + (i & 7));
        Store.forget(k);           // back-to-back put+remove, which is the table's worst path
      }
      if (Store.trackedValues() != 0) throw new IllegalStateException("leak " + Store.trackedValues());
    });

    // 4. A wildcard: one value tagged from 20k different sources.
    run("wide-sources-20k", () -> {
      String v = "victim";
      for (int i = 0; i < 20_000; i++) Store.tag(v, "src" + i);
      int n = Store.ranges(v).size();
      if (n < 1) throw new IllegalStateException("no slices");
    });

    // 5. A structurally exploding shape: 60k appends each adding a distinct source.
    run("wide-sources-chain-60k", () -> {
      String cur = "";
      for (int i = 0; i < 60_000; i++) {
        String part = "s" + i; Store.tag(part, "p" + i);
        String next = "r" + (i & 15); Store.append(cur, next, part, 1); cur = next;
      }
      Store.ranges(cur);
    });

    // 6. A value replaced 100k times (each write a new cell for the same object).
    run("same-value-100k-rewrites", () -> {
      String v = "mutable";
      for (int i = 0; i < 100_000; i++) Store.tag(v, "p" + (i & 63));
      if (!Store.isTainted(v)) throw new IllegalStateException("lost");
    });

    // 7. Values dropped without release, checkpoint from a deep-ish caller.
    run("abandoned-then-checkpoint", () -> {
      for (int i = 0; i < 100_000; i++) { String v = "v" + i; Store.tag(v, "p" + (i & 3)); }
      Store.releaseScopeRoots();
      Store.checkpoint();
      if (Store.trackedValues() != 0) throw new IllegalStateException("leak");
    });

    // 8. Snapshot round trip of a deep chain.
    run("snapshot-deep-50k", () -> {
      String cur = "a"; Store.tag(cur, "p");
      for (int i = 0; i < 50_000; i++) { String next = "d" + (i & 15); Store.append(cur, next, "x", 1); cur = next; }
      Object snap = Store.snapshot();
      Store.closeScope();
      Store.openScope(); Store.setValueCap(0);
      Store.restore(snap);
      if (Store.trackedValues() < 1) throw new IllegalStateException("snapshot lost");
    });

    // 9. GraphCodec round trip of a deep chain.
    run("codec-deep-20k", () -> {
      String cur = "a"; Store.tag(cur, "p");
      for (int i = 0; i < 20_000; i++) { String next = "d" + (i & 15); Store.append(cur, next, "x", 1); cur = next; }
      byte[] bytes = GraphCodec.encode(Store.cellOf(cur), Store.currentSources());
      GraphCodec.Graph g = GraphCodec.decode(bytes);
      if (g == null || g.root == null) throw new IllegalStateException("codec lost");
    });

    // 10. Nested scopes 30k deep.
    run("nested-scopes-30k", () -> {
      for (int i = 0; i < 30_000; i++) Store.openScope();
      String v = "x"; Store.tag(v, "p");
      if (!Store.isTainted(v)) throw new IllegalStateException("lost");
      for (int i = 0; i < 30_000; i++) Store.closeScope();
    });

    // 11. A dimension: 20k fields on one bean.
    run("bean-20k-fields", () -> {
      Object bean = new Object(); Store.tag(bean, "p");
      for (int i = 0; i < 20_000; i++) { String fv = "f" + i; Store.tag(fv, "p" + (i & 31)); Store.writeField(bean, "f" + i, Store.cellOf(fv)); }
      if (Store.fieldNames(bean).size() != 20_000) throw new IllegalStateException("lost fields");
      Store.ranges(bean);
    });

    // 12. A 10MB value.
    run("10mb-value", () -> {
      StringBuilder b = new StringBuilder(10_000_000);
      for (int i = 0; i < 10_000_000; i++) b.append((char) ('a' + (i & 15)));
      String big = b.toString();
      Store.tag(big, "p");
      Store.ranges(big);
    });

    // 13. Concurrent scopes, 8 threads x 100k.
    run("concurrent-8x100k", () -> {
      Thread[] ts = new Thread[8];
      for (int t = 0; t < ts.length; t++) {
        ts[t] = new Thread(() -> {
          Store.openScope(); Store.setValueCap(0);
          for (int i = 0; i < 100_000; i++) Store.tag("v" + i, "p" + (i & 15));
          Store.closeScope();
        });
        ts[t].start();
      }
      for (Thread t : ts) { try { t.join(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); } }
    });
  }
}
