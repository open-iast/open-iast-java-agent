package com.github.java.sec.openiast.store;

/** A snapshot of the taint graph's size: live cells, indexed structures, roots, epoch, peak. */
public final class GraphStats {
  private final int liveCells;
  private final int indexed;
  private final int roots;
  private final int epoch;
  private final int peakCells;

  public GraphStats(int liveCells, int indexed, int roots, int epoch, int peakCells) {
    this.liveCells = liveCells;
    this.indexed = indexed;
    this.roots = roots;
    this.epoch = epoch;
    this.peakCells = peakCells;
  }

  public int liveCells() {
    return liveCells;
  }

  public int indexed() {
    return indexed;
  }

  public int roots() {
    return roots;
  }

  public int epoch() {
    return epoch;
  }

  public int peakCells() {
    return peakCells;
  }

  @Override
  public String toString() {
    return "GraphStats{live=" + liveCells + ", indexed=" + indexed + ", roots=" + roots
        + ", epoch=" + epoch + ", peak=" + peakCells + "}";
  }
}
