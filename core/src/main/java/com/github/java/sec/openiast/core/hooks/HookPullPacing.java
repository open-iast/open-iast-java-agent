package com.github.java.sec.openiast.core.hooks;

import java.util.concurrent.ThreadLocalRandom;

/**
 * How long the hook timer waits between two pulls.
 *
 * <p>A fleet of agents polling a console is two problems wearing one shape: a <em>quiet</em> console
 * must not be hammered (every agent pays a bearer check even on a 304), and a <em>failing</em>
 * console must not be hammered harder exactly when it is already sick — a fixed period means every
 * agent in the fleet keeps its cadence while the console is down, which is the worst possible
 * moment to add load. So: the delay grows exponentially while pulls fail, collapses back to the
 * period on the first success, and can be spread out so a fleet does not tick in lockstep.
 *
 * <p>Backwards compatible by default: a pacing built with {@link #fixed(long)} — period as both the
 * period and the ceiling, no jitter — reproduces the old fixed-period timer exactly, which is what
 * an agent that sets no new configuration gets.
 *
 * @since 0.1.0
 */
public final class HookPullPacing {

  /** The smallest delay the timer will ever schedule, so a bad config cannot spin the thread. */
  static final long MIN_DELAY_MS = 1;

  private final long periodMs;
  private final long ceilingMs;
  private final double jitterRatio;
  /** Source of jitter draws in [0, 1); injectable so a test can pin the spread. */
  private final java.util.function.DoubleSupplier randomness;

  /**
   * The behaviour of an agent that configures nothing: the same delay every time.
   *
   * @param periodMs the pull period
   * @return pacing with no growth and no jitter
   */
  public static HookPullPacing fixed(long periodMs) {
    return new HookPullPacing(periodMs, periodMs, 0.0, defaultRandomness());
  }

  /**
   * @param periodMs the delay after a successful pull (and the first delay)
   * @param ceilingMs the largest delay a run of failures may reach; values below the period are
   *     raised to it, so a misconfiguration cannot silently shorten the period
   * @param jitterRatio the extra delay added per pull, as a fraction of the base delay in [0, 1];
   *     0 for no jitter. Jitter only ever adds delay — never pull faster than the base.
   */
  public HookPullPacing(long periodMs, long ceilingMs, double jitterRatio) {
    this(periodMs, ceilingMs, jitterRatio, defaultRandomness());
  }

  HookPullPacing(
      long periodMs, long ceilingMs, double jitterRatio,
      java.util.function.DoubleSupplier randomness) {
    this.periodMs = Math.max(MIN_DELAY_MS, periodMs);
    this.ceilingMs = Math.max(this.periodMs, ceilingMs);
    this.jitterRatio = Double.isFinite(jitterRatio)
        ? Math.max(0.0, Math.min(1.0, jitterRatio))
        : 0.0;
    this.randomness = randomness;
  }

  /**
   * The console's configured period, which the first pull and every recovered pull use.
   *
   * @return the period in milliseconds, never below {@link #MIN_DELAY_MS}
   */
  public long periodMs() {
    return periodMs;
  }

  /** The cap on the exponential growth, in milliseconds. */
  public long ceilingMs() {
    return ceilingMs;
  }

  /** The configured jitter fraction, in [0, 1]. */
  public double jitterRatio() {
    return jitterRatio;
  }

  /** True when a run of failures is allowed to slow the timer down at all. */
  public boolean backoffEnabled() {
    return ceilingMs > periodMs;
  }

  /**
   * The delay before the next pull.
   *
   * @param consecutiveErrors how many pulls have failed in a row; 0 after a good pull
   * @return the delay in milliseconds, between the period and the ceiling times
   *     {@code (1 + jitterRatio)}
   */
  public long delayAfter(long consecutiveErrors) {
    long base = periodMs;
    // Double per error up to the ceiling. Written as a loop rather than 1L << n so an error
    // count from a console that has been down for weeks cannot overflow into a negative delay.
    for (long i = 0; i < consecutiveErrors && base < ceilingMs; i++) {
      base = base > ceilingMs / 2 ? ceilingMs : base * 2;
    }
    if (jitterRatio <= 0.0) {
      return base;
    }
    // Positive-only jitter: a fleet spread over up to one base period, never below the base.
    long extra = (long) (base * jitterRatio * randomness.getAsDouble());
    return base + extra;
  }

  @Override
  public String toString() {
    return "HookPullPacing{period=" + periodMs + "ms, ceiling=" + ceilingMs + "ms, jitter="
        + jitterRatio + "}";
  }

  private static java.util.function.DoubleSupplier defaultRandomness() {
    return () -> ThreadLocalRandom.current().nextDouble();
  }
}
