package com.github.java.sec.openiast.store;

/** Counters for the store, for tests and the diagnostics endpoint. */
public final class StoreStats {

  long cellsCreated;
  long cellsInterned;
  long interningHits;
  long expansions;
  long expansionCacheHits;
  long unionNoops;
  int maxChainDepth;
  int maxCells;
  long valueInterns;
  long tagInterns;
  long checkpoints;
  /**
   * Append loops the store folded into a REPEAT node, and the cells that folding avoided.
   *
   * <p>Folding is a shape decision, and a product needs to see it: "this request ran a 400-step
   * append loop, it became one node" is the evidence that the optimisation engaged, and a loop
   * that was DECLINED (parts with different sources, a break in the chain) is the signal that the
   * memory is going to grow with the loop length. Counting both makes the difference visible
   * instead of silent.
   */
  long appendLoopsFolded;
  /** Appends that would have folded but did not (a different part, or a non-append chain). */
  long appendLoopsDeclined;
  /** Cells a folded loop did not materialise, summed over the request. */
  long repeatedCellsSaved;
  /**
   * Expansions whose chain exceeded the depth cap and degraded to whole-value spans.
   *
   * <p>The one silent degradation in the engine: the flow survives, the offsets do not. Counting
   * it is what lets a product say "this request's slices are coarse", instead of reporting a
   * plausible-looking but imprecise span with no indication anything was given up.
   */
  long depthCapped;

  public long cellsCreated() {
    return cellsCreated;
  }

  public long cellsInterned() {
    return cellsInterned;
  }

  public long interningHits() {
    return interningHits;
  }

  public long expansions() {
    return expansions;
  }

  public long expansionCacheHits() {
    return expansionCacheHits;
  }

  public long unionNoops() {
    return unionNoops;
  }

  public int maxChainDepth() {
    return maxChainDepth;
  }

  public int maxCells() {
    return maxCells;
  }

  public long valueInterns() {
    return valueInterns;
  }

  public long tagInterns() {
    return tagInterns;
  }

  public long checkpoints() {
    return checkpoints;
  }

  void clear() {
    cellsCreated = 0;
    cellsInterned = 0;
    interningHits = 0;
    expansions = 0;
    expansionCacheHits = 0;
    unionNoops = 0;
    maxChainDepth = 0;
    maxCells = 0;
    valueInterns = 0;
    tagInterns = 0;
    checkpoints = 0;
  }

  public long appendLoopsFolded() {
    return appendLoopsFolded;
  }

  public long appendLoopsDeclined() {
    return appendLoopsDeclined;
  }

  public long repeatedCellsSaved() {
    return repeatedCellsSaved;
  }

  public long depthCapped() {
    return depthCapped;
  }

  @Override
  public String toString() {
    return "StoreStats{cells=" + cellsCreated + ", interned=" + cellsInterned
        + ", hits=" + interningHits + ", expansions=" + expansions
        + ", cacheHits=" + expansionCacheHits + ", unionNoops=" + unionNoops
        + ", maxChain=" + maxChainDepth + ", maxCells=" + maxCells
        + ", loopsFolded=" + appendLoopsFolded + ", loopsDeclined=" + appendLoopsDeclined
        + ", cellsSaved=" + repeatedCellsSaved + ", depthCapped=" + depthCapped + "}";
  }
}
