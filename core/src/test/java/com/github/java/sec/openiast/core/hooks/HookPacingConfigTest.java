package com.github.java.sec.openiast.core.hooks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import com.github.java.sec.openiast.core.OpenIastPlugin;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The configuration an operator actually writes, read through the base's real config getters.
 *
 * <p>A pacing class that works and is never wired is not a feature: this pins the three keys, the
 * default that reproduces the old fixed timer, and the offline-typed values the base's parsers
 * reject (which must fall back rather than silently disable the timer).
 */
class HookPacingConfigTest {

  @Test
  void anAgentThatConfiguresNothingGetsTheOldThirtySecondTimer() {
    HookPullPacing pacing = OpenIastPlugin.hookPacingOf(contextOf(new LinkedHashMap<String, String>()));
    assertNotNull(pacing);
    assertEquals(30_000, pacing.periodMs(), "the period a fleet already runs on");
    assertFalse(pacing.backoffEnabled(), "and nothing grows: the old fixed timer, exactly");
    assertEquals(0.0, pacing.jitterRatio(), "and nothing is spread");
    for (long failures = 0; failures < 10; failures++) {
      assertEquals(30_000, pacing.delayAfter(failures));
    }
  }

  @Test
  void everyPacingKnobIsReadFromItsConfigurationKey() {
    Map<String, String> config = new LinkedHashMap<String, String>();
    config.put("hookSyncPeriodMs", "5000");
    config.put("hookSyncBackoffMaxMs", "60000");
    config.put("hookSyncJitterRatio", "0.25");
    HookPullPacing pacing = OpenIastPlugin.hookPacingOf(contextOf(config));
    assertEquals(5_000, pacing.periodMs());
    assertEquals(60_000, pacing.ceilingMs());
    assertEquals(0.25, pacing.jitterRatio());
    assertTrue(pacing.backoffEnabled());
    // With the key jitter set, the delay is the base plus up to 25% of it — never exactly the base.
    assertTrue(pacing.delayAfter(0) >= 5_000 && pacing.delayAfter(0) <= 6_250,
        "the period plus its jitter: " + pacing.delayAfter(0));
    assertTrue(pacing.delayAfter(4) >= 60_000 && pacing.delayAfter(4) <= 75_000,
        "the ceiling plus its jitter: " + pacing.delayAfter(4));
  }

  @Test
  void aPeriodOfZeroStillMeansTheStartupPullOnly() {
    Map<String, String> config = new LinkedHashMap<String, String>();
    config.put("hookSyncPeriodMs", "0");
    assertNull(OpenIastPlugin.hookPacingOf(contextOf(config)), "no timer, as the key always meant");

    config.put("hookSyncPeriodMs", "-1000");
    assertNull(OpenIastPlugin.hookPacingOf(contextOf(config)), "a negative period is off, not a spin");
  }

  @Test
  void unreadableValuesFallBackInsteadOfDisablingTheTimer() {
    Map<String, String> config = new LinkedHashMap<String, String>();
    config.put("hookSyncPeriodMs", "thirty seconds");
    config.put("hookSyncBackoffMaxMs", "often");
    config.put("hookSyncJitterRatio", "a little");
    HookPullPacing pacing = OpenIastPlugin.hookPacingOf(contextOf(config));
    assertNotNull(pacing, "a typo does not turn the sync off");
    assertEquals(30_000, pacing.periodMs(), "the base's getters fall back to the default");
    assertEquals(30_000, pacing.ceilingMs());
    assertEquals(0.0, pacing.jitterRatio());
  }

  @Test
  void aJitterRatioAboveOneIsClampedNotTrusted() {
    Map<String, String> config = new LinkedHashMap<String, String>();
    config.put("hookSyncJitterRatio", "9");
    assertEquals(1.0, OpenIastPlugin.hookPacingOf(contextOf(config)).jitterRatio());
  }

  private static PluginContext contextOf(Map<String, String> config) {
    return new FakeContext(config);
  }

  /** The base's PluginContext surface the pacing reader touches, over a map. */
  static final class FakeContext implements PluginContext {
    private final Map<String, String> config;

    FakeContext(Map<String, String> config) {
      this.config = config;
    }

    @Override
    public InterceptorRegistry getRegistry() {
      throw new UnsupportedOperationException("not needed to read configuration");
    }

    @Override
    public String getConfig(String key) {
      return config.get(key);
    }

    @Override
    public String getConfig(String key, String defaultValue) {
      String value = config.get(key);
      return value == null ? defaultValue : value;
    }

    @Override
    public Map<String, String> getAllConfig() {
      return config;
    }

    @Override
    public String getPluginName() {
      return "open-iast";
    }
  }
}
