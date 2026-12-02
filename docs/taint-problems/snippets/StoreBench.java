// Reproduces the storage-engine argument in docs/taint-problems/03-storage-engine.md.
// Simulates DongTai's per-hop cost (clone whole range list + O(m^2) merge) against a node chain.
//   javac Bench2.java && java Bench2
// Expected: distinct-source ranges grow to n with ~n^2/2 materialized copies (clone cost) and
// tens of ms; a node chain is n nodes and ~0.06 ms regardless.

import java.util.*;

public class Bench2 {
  static class R { int s, e; final String n; R(int s,int e,String n){this.s=s;this.e=e;this.n=n;} }

  static List<R> dongtaiStep(List<R> old, int offset, int len, String src) {
    List<R> t = new ArrayList<>(old.size()+1);
    for (R r : old) t.add(new R(r.s, r.e, r.n));   // clone the whole list
    t.add(new R(offset, offset+len, src));          // add one
    for (int i = t.size()-1; i>=0; i--) {            // merge(): O(m^2)
      R a = t.get(i);
      for (int j = t.size()-1; j>=0; j--) {
        if (j==i) continue;
        R b = t.get(j);
        if (a.n.equals(b.n) && a.s <= b.e && b.s <= a.e) {
          a.s = Math.min(a.s,b.s); a.e = Math.max(a.e,b.e); t.remove(j);
          if (i > t.size()-1) i = t.size();
        }
      }
    }
    return t;
  }

  public static void main(String[] a) {
    for (int n : new int[]{50, 100, 200}) {
      long t0 = System.nanoTime();
      List<R> cur = new ArrayList<>(); int off=0; long materialized=0;
      for (int i=0;i<n;i++){ cur = dongtaiStep(cur, off, 11, "src"+i); off+=11; materialized += cur.size(); }
      long t1 = System.nanoTime();
      System.out.printf("distinct n=%-3d ranges=%d materializedCopies=%d time=%.2fms%n",
          n, cur.size(), materialized, (t1-t0)/1e6);
    }
    for (int n : new int[]{50, 100, 200}) {
      long t0 = System.nanoTime();
      Object parent=null; int off=0; long nodes=0;
      for (int i=0;i<n;i++){ parent = new Object[]{parent, off, 11}; off+=11; nodes++; }
      long t1 = System.nanoTime();
      System.out.printf("node      n=%-3d nodes=%d time=%.2fms%n", n, nodes, (t1-t0)/1e6);
    }
  }
}
