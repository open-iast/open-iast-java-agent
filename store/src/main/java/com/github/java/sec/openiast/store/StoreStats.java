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

  @Override
  public String toString() {
    return "StoreStats{cells=" + cellsCreated + ", interned=" + cellsInterned
        + ", hits=" + interningHits + ", expansions=" + expansions
        + ", cacheHits=" + expansionCacheHits + ", unionNoops=" + unionNoops
        + ", maxChain=" + maxChainDepth + ", maxCells=" + maxCells + "}";
  }
}
