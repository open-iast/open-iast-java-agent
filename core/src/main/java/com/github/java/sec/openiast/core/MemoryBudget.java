package com.github.java.sec.openiast.core;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;

/**
 * The agent's share of the application's heap, computed from what the JVM actually has.
 *
 * <p>The store and the base's taint shadow both live inside the application's process, and the
 * available heap is not knowable ahead of time: the same agent runs under {@code -Xmx512m} on a
 * container and {@code -Xmx8g} on a VM. A fixed value cap is therefore wrong on at least one of
 * them. This budget is a fraction of the <em>live</em> max heap ({@code Runtime.maxMemory()},
 * which honours container limits), so the taint tier scales with the deployment instead of
 * guessing.
 *
 * <p>Two numbers matter:
 *
 * <ul>
 *   <li><b>The tier budget</b> — how much heap the taint tier may target: 15% of the heap by
 *       default, floored at 32 MB (an agent should work on a small heap too) and capped at
 *       whatever the operator set. A per-value cost of ~400 B at the base and ~30 B at the store
 *       turns this into the marks/values caps.
 *   <li><b>The emergency floor</b> — when the used heap passes a high fraction of the max, the
 *       agent stops adding taint (the "shrink" mode): the application surviving matters more than
 *       one more finding. It resumes once the heap falls below a hysteresis line.
 * </ul>
 *
 * @since 0.2.0
 */
public final class MemoryBudget {

  /** The taint tier's default share of the heap. */
  public static final double DEFAULT_TIER_FRACTION = 0.15;
  /** Never target less than this, even on a tiny heap: the tier must still work. */
  public static final long MIN_TIER_BYTES = 32L * 1024 * 1024;
  /** The used-heap fraction at which the agent stops growing the taint tier. */
  public static final double DEFAULT_SHRINK_FRACTION = 0.85;
  /** The used-heap fraction at which it resumes (hysteresis so it does not flap). */
  public static final double DEFAULT_RESUME_FRACTION = 0.72;
  /**
   * The average bytes a taint tier pays per marked value: the base's marks (measured ~163 B at
   * 100k/200k distinct values, GitHub 21, JDK defaults) plus the product store's cell (~27 B).
   * Rounded up so the derived cap is conservative.
   */
  public static final long BYTES_PER_VALUE_ESTIMATE = 200;

  private final long maxHeap;
  private final long tierBytes;
  private final double shrinkFraction;
  private final double resumeFraction;
  private final MemoryMXBean memory;

  /**
   * Derives the budget from the live JVM.
   *
   * @param tierFraction the tier's share of the heap, or 0 for the default
   * @param tierBytesOverride a hard tier size in bytes, or 0 to derive it from the fraction
   * @param shrinkFraction the used-heap fraction that stops taint growth, or 0 for the default
   * @param resumeFraction the fraction that resumes it, or 0 for the default
   */
  public MemoryBudget(
      double tierFraction,
      long tierBytesOverride,
      double shrinkFraction,
      double resumeFraction) {
    this.memory = ManagementFactory.getMemoryMXBean();
    this.maxHeap = Runtime.getRuntime().maxMemory();
    double fraction = tierFraction > 0 && tierFraction < 1 ? tierFraction : DEFAULT_TIER_FRACTION;
    long derived = tierBytesOverride > 0 ? tierBytesOverride : (long) (maxHeap * fraction);
    this.tierBytes = Math.max(MIN_TIER_BYTES, Math.min(derived, maxHeap / 2));
    this.shrinkFraction =
        shrinkFraction > 0 && shrinkFraction < 1 ? shrinkFraction : DEFAULT_SHRINK_FRACTION;
    this.resumeFraction =
        resumeFraction > 0 && resumeFraction < this.shrinkFraction
            ? resumeFraction
            : DEFAULT_RESUME_FRACTION;
  }

  /** The budget for this JVM with every default. */
  public static MemoryBudget defaults() {
    return new MemoryBudget(0, 0, 0, 0);
  }

  /** The max heap the JVM reports (container-aware). */
  public long maxHeapBytes() {
    return maxHeap;
  }

  /** How much heap the taint tier may target. */
  public long tierBytes() {
    return tierBytes;
  }

  /** The value cap this budget implies, using {@link #BYTES_PER_VALUE_ESTIMATE}. */
  public int valueCapFromBudget() {
    long values = tierBytes / BYTES_PER_VALUE_ESTIMATE;
    // Never zero: a tiny tier still tracks something, the store's own floor is 2^18 but this is
    // the tighter of the two (an operator override wins over both).
    if (values < 1024) {
      values = 1024;
    }
    return (int) Math.min(values, Integer.MAX_VALUE);
  }

  /** The used-heap fraction right now. */
  public double usedFraction() {
    MemoryUsage usage = memory.getHeapMemoryUsage();
    long used = usage.getUsed();
    return maxHeap <= 0 ? 0 : (double) used / maxHeap;
  }

  /**
   * Whether the agent should stop adding taint right now.
   *
   * <p>Stateful on purpose (a hysteresis latch): once past the shrink line the agent stays
   * shrunk until the heap falls below the resume line, so it does not toggle on every allocation.
   *
   * @param shrunkNow the latch from the previous call
   * @return the latch to keep for the next call
   */
  public boolean nextShrunk(boolean shrunkNow) {
    double used = usedFraction();
    if (shrunkNow) {
      return used > resumeFraction;
    }
    return used >= shrinkFraction;
  }

  /** Whether the budget is currently in shrink mode, evaluated fresh (one memory read). */
  public boolean shrinking() {
    return usedFraction() >= shrinkFraction;
  }

  @Override
  public String toString() {
    return "MemoryBudget{maxHeap=" + (maxHeap >> 20) + "MB, tier=" + (tierBytes >> 20)
        + "MB, valueCap=" + valueCapFromBudget() + ", shrinkAt=" + shrinkFraction
        + ", resumeAt=" + resumeFraction + '}';
  }
}
