package com.github.java.sec.openiast.core.hooks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * The timer's delay arithmetic: growth while the console is failing, collapse on recovery, and a
 * jitter that can be switched off.
 *
 * <p>Asserted on the delays themselves rather than on tick counts, because the properties that
 * matter — "never longer than the ceiling", "never shorter than the period", "the first delay is
 * the period" — are invisible from a count of pulls and are exactly what a fleet of thousands
 * depends on.
 */
class HookPullPacingTest {

  @Test
  void anUnconfiguredAgentKeepsItsFixedPeriod() {
    // The compatibility promise: an agent that sets nothing behaves as it always did.
    HookPullPacing fixed = HookPullPacing.fixed(30_000);
    assertEquals(30_000, fixed.periodMs());
    assertEquals(30_000, fixed.ceilingMs());
    assertEquals(0.0, fixed.jitterRatio());
    assertFalse(fixed.backoffEnabled(), "nothing grows");
    for (long failures = 0; failures < 20; failures++) {
      assertEquals(30_000, fixed.delayAfter(failures), "still 30s after " + failures + " failures");
    }
  }

  @Test
  void aFailingConsoleIsRetriedEverMoreSlowlyUpToItsCeiling() {
    HookPullPacing backingOff = new HookPullPacing(1_000, 60_000, 0.0);
    assertTrue(backingOff.backoffEnabled());
    assertEquals(1_000, backingOff.delayAfter(0), "a good pull gets the normal period");
    assertEquals(2_000, backingOff.delayAfter(1));
    assertEquals(4_000, backingOff.delayAfter(2));
    assertEquals(8_000, backingOff.delayAfter(3));
    assertEquals(16_000, backingOff.delayAfter(4));
    assertEquals(32_000, backingOff.delayAfter(5));
    assertEquals(60_000, backingOff.delayAfter(6), "clamped to the ceiling, not doubled past it");
    assertEquals(60_000, backingOff.delayAfter(200), "a console down for weeks is still retried");
  }

  @Test
  void aCeilingBelowThePeriodCannotShortenThePeriod() {
    // A misconfiguration (ceiling < period) must not turn into "pull faster than configured".
    HookPullPacing odd = new HookPullPacing(30_000, 5_000, 0.0);
    assertEquals(30_000, odd.periodMs());
    assertEquals(30_000, odd.ceilingMs(), "raised to the period, not lowered to 5s");
    assertFalse(odd.backoffEnabled());
    assertEquals(30_000, odd.delayAfter(0));
    assertEquals(30_000, odd.delayAfter(6));
  }

  @Test
  void jitterOnlyAddsDelayAndStaysWithinItsRatio() {
    // A pinned draw of 0.5 makes the expected add easy to check; the range is what matters.
    // extra = base * ratio * draw, so 1000*0.5*0.5 = 250 on top of the base.
    HookPullPacing jittered = new HookPullPacing(1_000, 4_000, 0.5, () -> 0.5);
    assertEquals(1_250, jittered.delayAfter(0));
    assertEquals(2_500, jittered.delayAfter(1));
    assertEquals(5_000, jittered.delayAfter(2), "the ceiling is jittered too, so the spread survives backoff");
    for (long failures = 0; failures < 10; failures++) {
      if (failures > 3) {
        break; // past 3 errors the base is pinned at the ceiling
      }
      long base = failures >= 3 ? 4_000 : 1_000L << (int) failures;
      long delay = jittered.delayAfter(failures);
      assertTrue(delay >= base, "never faster than the base: " + delay + " >= " + base);
      assertTrue(delay <= base * 3 / 2, "never past the ratio: " + delay + " <= " + base * 3 / 2);
    }
  }

  @Test
  void jitterCanBeSwitchedOff() {
    // 0 means 0 exactly, not "a very small random number": an operator comparing logs needs that.
    HookPullPacing plain = new HookPullPacing(1_000, 8_000, 0.0);
    assertEquals(1_000, plain.delayAfter(0));
    assertEquals(2_000, plain.delayAfter(1));
    assertEquals(8_000, plain.delayAfter(3));
    // Called twice with the same inputs, a jitter-free pacing answers the same both times.
    java.util.Set<Long> seen = new java.util.HashSet<Long>();
    for (int i = 0; i < 20; i++) {
      seen.add(plain.delayAfter(2));
    }
    assertEquals(java.util.Collections.singleton(4_000L), seen, "no randomness at all");
  }

  @Test
  void aJitterRatioOutsideItsRangeIsClampedRatherThanTrusted() {
    assertEquals(0.0, new HookPullPacing(1_000, 1_000, -0.3).jitterRatio(), "negative means off");
    assertEquals(1.0, new HookPullPacing(1_000, 1_000, 7.5).jitterRatio(), "clamped to at most one period");
    HookPullPacing nan = new HookPullPacing(1_000, 1_000, Double.NaN);
    assertEquals(0.0, nan.jitterRatio(), "an unreadable ratio is off, not NaN-propagated");
    assertEquals(1_000, nan.delayAfter(3));
  }

  @Test
  void aRandomDrawsSpreadTheFleetRatherThanMovingItTogether() {
    // The property a fleet needs: two pulls of the same period do not land on the same millisecond.
    HookPullPacing jittered = new HookPullPacing(10_000, 60_000, 0.5);
    java.util.Set<Long> seen = new java.util.HashSet<Long>();
    for (int i = 0; i < 50; i++) {
      seen.add(jittered.delayAfter(0));
    }
    assertTrue(seen.size() > 20, "draws really spread: " + seen.size() + " distinct delays in 50");
    for (Long delay : seen) {
      assertTrue(delay >= 10_000 && delay <= 15_000, "inside the spread: " + delay);
    }
  }

  @Test
  void thePeriodIsNeverZeroSoTheTimerCannotSpin() {
    HookPullPacing tiny = new HookPullPacing(0, 0, 0.0);
    assertEquals(HookPullPacing.MIN_DELAY_MS, tiny.periodMs());
    assertNotEquals(0L, tiny.delayAfter(0));
    assertTrue(tiny.delayAfter(3) >= HookPullPacing.MIN_DELAY_MS);
  }
}
