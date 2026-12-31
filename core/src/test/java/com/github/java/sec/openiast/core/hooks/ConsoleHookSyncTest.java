package com.github.java.sec.openiast.core.hooks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.InterceptorDefinition;
import com.github.cc11001100.weavergirl.api.matcher.ClassMatcher;
import com.github.cc11001100.weavergirl.api.matcher.MethodMatcher;
import com.github.cc11001100.weavergirl.api.pointcut.Pointcut;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * The contract between the console's answer and this agent's cut-points: parse, compare by
 * version, register / re-register / withdraw, refuse the unknown, and never let a bad pull tear
 * down a hook that already works.
 */
class ConsoleHookSyncTest {

  private static final String FIND_USER = "com.example.openiast.demo.Database.findUser";
  private static final String ORDER_DAO = "com.example.openiast.demo.OrderDao.read";

  // ---------------------------------------------------------------------------------------------
  // Parsing: the console's wire shape, and the answers that must be refused whole

  @Test
  void parsesTheConsoleAnswer() throws Exception {
    String json = "{\"version\":7,\"rules\":[{\"id\":1,\"name\":\"findUser\",\"kind\":\"METHOD\","
        + "\"pointcut\":\"execution(* com.example.Database.findUser(..))\","
        + "\"adviceMode\":\"iast-sink\",\"attributes\":\"{\\\"sinkKind\\\":\\\"sql\\\"}\","
        + "\"enabled\":true,\"version\":7}]}";
    ConsoleHookClient.Fetch fetch = ConsoleHookClient.parse(json);
    assertEquals(7, fetch.version());
    assertEquals(1, fetch.rules().size());
    HookRule rule = fetch.rules().get(0);
    assertEquals(1L, rule.id());
    assertEquals("findUser", rule.name());
    assertEquals("METHOD", rule.kind());
    assertEquals("execution(* com.example.Database.findUser(..))", rule.pointcut());
    assertEquals("iast-sink", rule.adviceMode());
    assertTrue(rule.enabled());
    assertEquals(7, rule.version());
    assertEquals("hooks-v7", fetch.etag());
  }

  @Test
  void malformedAnswersAreRefusedWhole() {
    String[] bad = {
      "",                                       // empty
      "not json",                               // not an object
      "{\"version\":1}",                        // rules missing
      "{\"rules\":[]}",                         // version missing
      "{\"version\":\"x\",\"rules\":[]}",       // version not a number
      "{\"version\":1,\"rules\":3}",            // rules not a list
      "{\"version\":1,\"rules\":[{\"id\":1}]}"  // a rule missing its fields
    };
    for (String answer : bad) {
      try {
        ConsoleHookClient.parse(answer);
        fail("a malformed answer must be refused whole, accepted: " + answer);
      } catch (Exception expected) {
        // the point: refuse, never half-apply
      }
    }
  }

  @Test
  void theAttributesJsonIsReadableByTheFactory() throws Exception {
    assertNotNull(ConsoleHookClient.parseJson("{\"ruleId\":\"sql-injection\",\"sinkKind\":\"sql\"}"));
  }

  // ---------------------------------------------------------------------------------------------
  // apply: register, re-register on a version bump, withdraw what the console dropped

  @Test
  void aNewRuleIsRegisteredAndAVersionBumpReRegistersIt() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(4, rule(1, FIND_USER, 1)));
    ConsoleHookSync.PullOutcome first = f.sync.syncNow();
    assertEquals(1, first.changes, "one rule registered");
    assertEquals(1, first.active);
    assertEquals(1, f.sync.appliedRules());
    assertEquals("probe-console-hook-1", f.registry.onlyName());

    // Same id, same version: nothing to do, and nothing re-registered.
    f.answer(fetch(4, rule(1, FIND_USER, 1)));
    assertEquals(0, f.sync.syncNow().changes, "an unchanged rule is not a change");
    assertEquals(1, f.registry.registrations, "no second register for the same version");

    // Same id, new version, new pointcut: the old definition goes before the new one lands.
    f.answer(fetch(5, rule(1, ORDER_DAO, 2)));
    ConsoleHookSync.PullOutcome bumped = f.sync.syncNow();
    assertEquals(1, bumped.changes, "a version bump is a change");
    assertEquals(1, f.registry.size(), "the old definition was withdrawn, not left behind");
    assertTrue(f.registry.only().getPointcut().toString().contains("OrderDao"),
        "the replacement targets the new pointcut: " + f.registry.only().getPointcut());
    assertEquals(2, f.registry.registrations, "exactly one re-registration");
    assertEquals(1, f.registry.unregistrations, "exactly one withdrawal");
  }

  @Test
  void aRuleTheConsoleNoLongerSendsIsWithdrawn() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(1, rule(1, FIND_USER, 1), rule(2, ORDER_DAO, 1)));
    f.sync.syncNow();
    assertEquals(2, f.registry.size());
    assertEquals(2, f.sync.appliedRules());

    f.answer(fetch(2, rule(2, ORDER_DAO, 1)));
    ConsoleHookSync.PullOutcome withdrawn = f.sync.syncNow();
    assertEquals(1, withdrawn.changes, "the vanished rule is one change");
    assertEquals(1, withdrawn.active);
    assertEquals(1, f.sync.appliedRules());
    assertEquals("probe-console-hook-2", f.registry.onlyName(),
        "the surviving rule is the one the console still sends");
  }

  @Test
  void aDisabledRuleIsStillSentButNotApplied() throws Exception {
    // The console's delete is a tombstone (enabled=false), not a disappearance: the sync has to
    // honour the flag, or deleting a rule would silently keep the hook alive.
    Fixture f = new Fixture();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    f.sync.syncNow();
    assertEquals(1, f.registry.size());

    f.answer(fetch(2, disabled(rule(1, FIND_USER, 2))));
    ConsoleHookSync.PullOutcome withdrawn = f.sync.syncNow();
    assertEquals(1, withdrawn.changes);
    assertEquals(0, withdrawn.active);
    assertEquals(0, f.sync.appliedRules());
    assertEquals(0, f.registry.size(), "a disabled rule leaves the registry");
  }

  @Test
  void anUnknownAdviceIsReportedAndLeavesTheLastGoodHookInPlace() throws Exception {
    // A rule edited to an advice this agent does not implement is refused, not guessed at: the
    // hook from the previous version keeps serving, and the refusal is visible to an operator.
    Fixture f = new Fixture(KNOWS_IAST_SINK);
    f.answer(fetch(1, rule(1, FIND_USER, 1), rule(2, ORDER_DAO, 1)));
    f.sync.syncNow();
    assertEquals(2, f.registry.size());

    f.answer(fetch(2, withAdvice(rule(1, FIND_USER, 2), "iast-no-such-advice"),
        rule(2, ORDER_DAO, 1)));
    ConsoleHookSync.PullOutcome refused = f.sync.syncNow();
    assertEquals(0, refused.changes, "a refused rule is not a change");
    assertEquals(1, f.sync.skippedUnknownAdvice());
    assertEquals(0, f.sync.rejectedParses(), "an unknown advice is not a parse failure");
    assertEquals(2, refused.active, "the last good hook stays, and the untouched rule stays");
    assertEquals(2, f.registry.size());
    assertNotNull(refused.lastRejection);
    assertTrue(refused.lastRejection.contains("unknown adviceMode"),
        "the refusal names the reason for an operator: " + refused.lastRejection);
  }

  @Test
  void anUnparsablePointcutIsSkippedAndCounted() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    f.sync.syncNow();
    assertEquals(1, f.registry.size());

    f.answer(fetch(2, withPointcut(rule(1, FIND_USER, 2), "execution(* ((")));
    ConsoleHookSync.PullOutcome refused = f.sync.syncNow();
    assertEquals(0, refused.changes);
    assertEquals(1, f.sync.rejectedParses());
    assertEquals(0, f.sync.skippedUnknownAdvice());
    assertEquals(1, f.registry.size(), "the last good definition is not torn down by garbage");
    assertNotNull(refused.lastRejection);
  }

  @Test
  void aPartialAnswerAppliesTheGoodRulesAndRefusesOnlyTheBadOnes() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(9, rule(1, FIND_USER, 1),
        withPointcut(rule(2, ORDER_DAO, 1), "execution(* ((")));
    ConsoleHookSync.PullOutcome outcome = f.sync.syncNow();
    assertEquals(1, outcome.changes, "the good rule is still applied");
    assertEquals(1, outcome.active);
    assertEquals(1, f.sync.rejectedParses());
    assertEquals(1, f.registry.size());
    assertEquals(9, outcome.version, "the console's version is taken even when a rule was refused");
  }

  // ---------------------------------------------------------------------------------------------
  // syncNow: the 304, the failure, and the state neither may disturb

  @Test
  void a304AppliesNothingAndKeepsTheState() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(2, rule(1, FIND_USER, 1)));
    f.sync.syncNow();
    assertEquals("hooks-v2", f.source.knownTag, "the etag the agent holds after a real answer");

    f.answer(null); // 304
    ConsoleHookSync.PullOutcome notModified = f.sync.syncNow();
    assertTrue(notModified.notModified, "the 304 is told apart from 'applied 0 changes'");
    assertEquals(0, notModified.changes);
    assertEquals(1, notModified.active);
    assertEquals(1, f.registry.size(), "a 304 withdrew nothing");
    assertEquals(0, f.registry.unregistrations, "a 304 unregistered nothing");
    assertEquals("hooks-v2", f.source.knownTag, "the held version did not move");
    assertEquals(2, f.sync.version(), "the applied version did not move");
  }

  @Test
  void theFirstPullCarriesNoIfNoneMatchHeader() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    f.sync.syncNow();
    assertNull(f.source.firstKnownTag, "a cold start must not claim to know any version");
    assertEquals("hooks-v1", f.source.knownTag, "and after the first answer it holds one");
  }

  @Test
  void aFailedPullRaisesAndLeavesTheAppliedRulesInPlace() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    f.sync.syncNow();
    assertEquals(1, f.registry.size());
    f.source.failure = new IOException("console answered HTTP 503");

    try {
      f.sync.syncNow();
      fail("a failed pull must raise, not silently keep state");
    } catch (IOException expected) {
      assertEquals("console answered HTTP 503", expected.getMessage());
    }
    assertEquals(1, f.registry.size(), "a 503 does not withdraw the cut-points");
    assertEquals(1, f.sync.appliedRules(), "nor does it make the sync forget what it holds");
    assertEquals("hooks-v1", f.source.knownTag, "a failed pull does not move the held version");
  }

  @Test
  void aRefusalIsNotRepeatedOnTheNextGoodPull() throws Exception {
    // The operator reads the latest line, so a refusal that is no longer true must not ride along.
    Fixture f = new Fixture(KNOWS_IAST_SINK);
    f.answer(fetch(1, withAdvice(rule(1, FIND_USER, 1), "iast-no-such-advice")));
    ConsoleHookSync.PullOutcome refused = f.sync.syncNow();
    assertNotNull(refused.lastRejection);

    f.answer(fetch(2, rule(1, FIND_USER, 1)));
    ConsoleHookSync.PullOutcome clean = f.sync.syncNow();
    assertNull(clean.lastRejection, "the next clean pull carries no stale refusal");
    assertNull(f.sync.lastRejection());
    assertEquals(1, f.sync.skippedUnknownAdvice(), "the counter still remembers it happened");
  }

  @Test
  void aPullAndTheTimerCannotRunAtTheSameTime() throws Exception {
    // The first tick and the startup pull can overlap. Two applies of one answer would register
    // against the registry twice, and a withdraw interleaved with a register leaves a hook in
    // place that the caller thinks it removed. The seam's contract: one pull at a time.
    Fixture f = new Fixture();
    f.source.next = fetch(1, rule(1, FIND_USER, 1));
    f.source.sticky = true;
    f.source.delayMs = 40;
    java.util.concurrent.ExecutorService drivers =
        java.util.concurrent.Executors.newFixedThreadPool(4);
    try {
      java.util.List<java.util.concurrent.Future<ConsoleHookSync.PullOutcome>> racing =
          new ArrayList<java.util.concurrent.Future<ConsoleHookSync.PullOutcome>>();
      for (int i = 0; i < 4; i++) {
        racing.add(drivers.submit(f.sync::syncNow));
      }
      for (java.util.concurrent.Future<ConsoleHookSync.PullOutcome> one : racing) {
        assertNotNull(one.get(10, java.util.concurrent.TimeUnit.SECONDS));
      }
    } finally {
      drivers.shutdownNow();
      f.source.delayMs = 0;
      f.source.sticky = false;
    }
    assertEquals(1, f.source.maxConcurrentFetches(),
        "pulls never overlapped, so no two applies raced on the registry");
    assertEquals(1, f.sync.appliedRules());
    assertEquals(1, f.registry.registrations);
  }

  @Test
  void stopLetsATickInFlightFinishSoTheCallersWithdrawSeesIt() throws Exception {
    // close() is stop() then withdrawAll(). If stop() aborted the tick mid-pull, the rule that
    // tick was about to apply would be counted as an error and never reach the applied map —
    // leaving a hook registered that withdrawAll then cannot take back.
    Fixture f = new Fixture();
    f.source.next = fetch(1, rule(1, FIND_USER, 1));
    f.source.sticky = true;
    f.source.delayMs = 400;
    f.source.refuseInterruption = true;
    f.sync.start(10, null);
    try {
      awaitAtLeast(f.source::calls, 1, 2000);
      f.sync.stop();
      assertEquals(0, f.sync.errors(), "the in-flight pull was not aborted into a counted error");
      assertEquals(1, f.sync.appliedRules(), "its rule landed before stop() returned");
      f.sync.withdrawAll();
      assertEquals(0, f.registry.size(), "so the caller's withdrawAll can take it back");
    } finally {
      f.source.delayMs = 0;
      f.source.sticky = false;
      f.source.refuseInterruption = false;
      f.sync.stop();
    }
  }

  @Test
  void withdrawAllEmptiesTheConsoleRulesAndLeavesTheRulePackAlone() throws Exception {
    Fixture f = new Fixture();
    f.registry.register(new InterceptorDefinition("rule-pack-sql", deadPointcut(), NOOP));
    f.answer(fetch(1, rule(1, FIND_USER, 1), rule(2, ORDER_DAO, 1)));
    f.sync.syncNow();
    assertEquals(3, f.registry.size());

    f.sync.withdrawAll();
    assertEquals(1, f.registry.size(), "only the rule pack's definition survived");
    assertEquals("rule-pack-sql", f.registry.onlyName());
    assertEquals(0, f.sync.appliedRules());

    // A later pull starts from a clean slate: it re-registers rather than believing it still holds
    // definitions that withdrawAll already removed.
    f.answer(fetch(1, rule(1, FIND_USER, 1), rule(2, ORDER_DAO, 1)));
    assertEquals(2, f.sync.syncNow().changes, "withdrawAll cleared the applied map too");
    assertEquals(3, f.registry.size());
  }

  // ---------------------------------------------------------------------------------------------
  // The timer: period, silence on 304, restart, no leaked thread

  @Test
  void theTimerPullsOnItsPeriodAndReportsOnlyRealChanges() throws Exception {
    Fixture f = new Fixture();
    CountingSink touched = new CountingSink();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    f.sync.start(40, touched);
    try {
      awaitAtLeast(f.source::calls, 3, 5000);
    } finally {
      f.sync.stop();
    }
    assertEquals(1, touched.count.get(), "one applying pull was reported, and it was the only one");
    assertFalse(touched.last.notModified);
    assertEquals(1, f.registry.registrations, "the timer re-pulled but registered once");
  }

  @Test
  void a304TickIsSilentButAFailedTickIsCounted() throws Exception {
    Fixture f = new Fixture();
    CountingSink touched = new CountingSink();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    f.sync.start(50, touched);
    try {
      awaitAtLeast(f.source::calls, 2, 5000);
      f.answer(null); // every later tick answers 304
      int calls = f.source.calls();
      awaitAtLeast(f.source::calls, calls + 3, 5000);
      assertEquals(1, touched.count.get(), "304 ticks are silent");

      f.source.failure = new IOException("console unreachable");
      awaitAtLeastMillis(() -> f.sync.errors() >= 1, 5000);
      assertEquals(1, f.sync.errors(), "a failed tick is counted, not thrown to the timer");
      assertEquals(1, f.registry.size(), "the cut-point survives the failure");
    } finally {
      f.sync.stop();
    }
  }

  @Test
  void stopStopsTheTimerAndStartingAgainResumesIt() throws Exception {
    Fixture f = new Fixture();
    f.sync.start(50);
    awaitAtLeast(f.source::calls, 2, 5000);
    f.sync.stop();
    assertTrue(awaitNoThread("open-iast-hook-sync", 2000), "its thread went with it");
    int settled = f.source.calls();
    Thread.sleep(150);
    assertEquals(settled, f.source.calls(), "stop really stopped the timer");

    f.sync.start(50);
    try {
      awaitAtLeast(f.source::calls, settled + 1, 5000);
    } finally {
      f.sync.stop();
    }
    assertTrue(awaitNoThread("open-iast-hook-sync", 2000));
  }

  @Test
  void aZeroPeriodMeansNoTimerAtAll() throws Exception {
    Fixture f = new Fixture();
    f.sync.start(0);
    Thread.sleep(150);
    assertEquals(0, f.source.calls(), "period 0 means 'the startup pull only'");
    assertTrue(awaitNoThread("open-iast-hook-sync", 1000));
  }

  // ---------------------------------------------------------------------------------------------
  // Pacing: the timer slows down while the console is failing and speeds back up when it recovers

  @Test
  void aFailingConsoleIsRetriedEverMoreSlowly() throws Exception {
    Fixture f = new Fixture();
    f.source.failure = new IOException("console unreachable");
    f.source.failureSticky = true; // a console that stays down, not one bad pull
    f.sync.start(new HookPullPacing(20, 400, 0.0));
    try {
      awaitAtLeastMillis(() -> f.sync.consecutiveErrors() >= 3, 5000);
      assertTrue(f.sync.lastDelayMs() >= 80,
          "three failures in a row earned a real wait, not the period: " + f.sync.lastDelayMs());
      assertEquals(0, f.registry.size(), "and nothing was applied from a console that never answered");
    } finally {
      f.sync.stop();
    }
  }

  @Test
  void aRecoveredConsoleIsPulledOnItsNormalPeriodAgain() throws Exception {
    Fixture f = new Fixture();
    f.source.failure = new IOException("console unreachable");
    f.source.failureSticky = true; // a console that is down, not one bad pull
    // A slow-growing ceiling: the peak delay a test waits through is ~160ms, not 400ms.
    f.sync.start(new HookPullPacing(20, 160, 0.0));
    try {
      awaitAtLeastMillis(() -> f.sync.consecutiveErrors() >= 2, 5000);
      assertTrue(f.sync.lastDelayMs() >= 40, "slowed while failing: " + f.sync.lastDelayMs());
      f.source.failure = null;
      f.source.failureSticky = false;
      f.answer(fetch(1, rule(1, FIND_USER, 1)));
      // The recovered pull is the one that clears the run: wait for it, not for two pulls that
      // would already have been scheduled by the failed one's delay.
      awaitAtLeastMillis(() -> f.sync.consecutiveErrors() == 0, 5000);
      assertEquals(20, f.sync.lastDelayMs(), "and the pace went straight back to the period");
      assertEquals(1, f.registry.size(), "the recovered pull applied the rule");
    } finally {
      f.sync.stop();
    }
  }

  @Test
  void theTimerReportsTheDelayItActuallyArmedWith() throws Exception {
    // The number an operator needs when a fleet is quiet: not call counts, the wait itself.
    Fixture f = new Fixture();
    f.sync.start(new HookPullPacing(30, 240, 0.0));
    try {
      awaitAtLeastMillis(() -> f.sync.lastDelayMs() >= 30, 5000);
      assertEquals(30, f.sync.lastDelayMs(), "a successful pull keeps the period");
    } finally {
      f.sync.stop();
    }
  }

  @Test
  void aJitterInsideTheTimerSpreadsTheDelayWithoutBreakingTheCeiling() throws Exception {
    Fixture f = new Fixture();
    f.answer(fetch(1, rule(1, FIND_USER, 1)));
    // A generous spread so the assertion is not a race: 30ms period, up to 60ms with the jitter.
    f.sync.start(new HookPullPacing(30, 30, 1.0));
    try {
      awaitAtLeast(f.source::calls, 3, 5000);
      assertTrue(f.sync.lastDelayMs() >= 30, "never faster than the period");
      assertTrue(f.sync.lastDelayMs() <= 60, "and never past one period of spread: " + f.sync.lastDelayMs());
    } finally {
      f.sync.stop();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // Harness: a scripted console, a registry that records, and rules built from real pointcuts

  static final class Fixture {
    final ScriptedSource source = new ScriptedSource();
    final RecordingRegistry registry = new RecordingRegistry();
    final ConsoleHookSync sync;

    Fixture() throws IOException {
      this(ALWAYS);
    }

    Fixture(ConsoleHookSync.AdviceFactory adviceFactory) throws IOException {
      sync = new ConsoleHookSync(source, registry, adviceFactory, "probe-console-");
    }

    void answer(ConsoleHookClient.Fetch fetch) {
      source.next = fetch;
    }
  }

  /** Builds the console's answer and round-trips it through the real parser. */
  static ConsoleHookClient.Fetch fetch(int version, HookRule... rules) throws IOException {
    StringBuilder json = new StringBuilder("{\"version\":").append(version).append(",\"rules\":[");
    for (int i = 0; i < rules.length; i++) {
      HookRule r = rules[i];
      if (i > 0) {
        json.append(',');
      }
      json.append("{\"id\":").append(r.id())
          .append(",\"name\":\"").append(r.name()).append('"')
          .append(",\"kind\":\"").append(r.kind()).append('"')
          .append(",\"pointcut\":\"").append(r.pointcut().replace("\"", "\\\"")).append('"')
          .append(",\"adviceMode\":\"").append(r.adviceMode()).append('"')
          .append(",\"attributes\":\"").append(r.attributes().replace("\"", "\\\"")).append('"')
          .append(",\"enabled\":").append(r.enabled())
          .append(",\"version\":").append(r.version())
          .append('}');
    }
    return ConsoleHookClient.parse(json.append("]}").toString());
  }

  /** A rule whose pointcut is a real base expression, so it is actually parsed and applied. */
  static HookRule rule(long id, String method, int version) {
    int dot = method.lastIndexOf('.');
    String owner = method.substring(0, dot);
    String name = method.substring(dot + 1);
    return new HookRule(id, "rule-" + id, "METHOD",
        "execution(* " + owner + "." + name + "(..))", "iast-sink", "{}", true, version);
  }

  static HookRule disabled(HookRule rule) {
    return new HookRule(rule.id(), rule.name(), rule.kind(), rule.pointcut(),
        rule.adviceMode(), rule.attributes(), false, rule.version());
  }

  static HookRule withAdvice(HookRule rule, String adviceMode) {
    return new HookRule(rule.id(), rule.name(), rule.kind(), rule.pointcut(),
        adviceMode, rule.attributes(), rule.enabled(), rule.version());
  }

  static HookRule withPointcut(HookRule rule, String pointcut) {
    return new HookRule(rule.id(), rule.name(), rule.kind(), pointcut,
        rule.adviceMode(), rule.attributes(), rule.enabled(), rule.version());
  }

  static Pointcut deadPointcut() {
    return new Pointcut(ClassMatcher.byName("no.such.Class"), MethodMatcher.byName("none"));
  }

  static final Interceptor NOOP = new Interceptor() {};

  /** Every advice resolves: the advice vocabulary belongs to the plugin, not to the sync. */
  static final ConsoleHookSync.AdviceFactory ALWAYS = rule -> NOOP;

  /** A factory with a narrow vocabulary, standing in for the plugin's real adviceFor(). */
  static final ConsoleHookSync.AdviceFactory KNOWS_IAST_SINK =
      rule -> "iast-sink".equals(rule.adviceMode()) ? NOOP : null;

  /** The console, scripted: a queued answer (null = 304), or a one-shot failure. */
  static final class ScriptedSource implements ConsoleHookSync.Source {
    ConsoleHookClient.Fetch next;
    IOException failure;
    String firstKnownTag;
    String knownTag;
    volatile long delayMs;
    /** True: hand every caller the same answer, so an overlap is visible. */
    volatile boolean sticky;
    /** True: keep raising {@link #failure} on every call, standing in for a console that is down. */
    volatile boolean failureSticky;
    /** True: a sleep here ignores interruption, standing in for a read that already reached the
     * console (an interrupt cannot cancel a blocking socket read). */
    volatile boolean refuseInterruption;
    private final AtomicInteger calls = new AtomicInteger();
    private final AtomicInteger inFlight = new AtomicInteger();
    private final AtomicInteger maxInFlight = new AtomicInteger();

    @Override
    public ConsoleHookClient.Fetch fetch(String knownVersionTag) throws IOException {
      int call = calls.incrementAndGet();
      if (call == 1) {
        firstKnownTag = knownVersionTag;
      }
      int now = inFlight.incrementAndGet();
      maxInFlight.accumulateAndGet(now, Math::max);
      try {
        if (delayMs > 0) {
          long until = System.currentTimeMillis() + delayMs;
          while (System.currentTimeMillis() < until) {
            try {
              Thread.sleep(Math.min(20, Math.max(1, until - System.currentTimeMillis())));
            } catch (InterruptedException interrupted) {
              if (!refuseInterruption) {
                Thread.currentThread().interrupt();
                break;
              }
            }
          }
        }
        IOException raised = failure; // read once: the test may clear it mid-flight
        if (raised != null) {
          if (!failureSticky) {
            failure = null; // one bad pull, then the console is back
          }
          throw raised;
        }
        ConsoleHookClient.Fetch answer = next;
        if (!sticky) {
          next = null;
        }
        knownTag = answer == null ? knownVersionTag : answer.etag();
        return answer;
      } finally {
        inFlight.decrementAndGet();
      }
    }

    int calls() {
      return calls.get();
    }

    int maxConcurrentFetches() {
      return maxInFlight.get();
    }
  }

  /** The base's registry, recording enough to tell a withdrawal from a re-registration. */
  static final class RecordingRegistry implements InterceptorRegistry {
    final Map<String, InterceptorDefinition> held =
        new LinkedHashMap<String, InterceptorDefinition>();
    int registrations;
    int unregistrations;

    @Override
    public synchronized void register(InterceptorDefinition definition) {
      if (!held.containsKey(definition.getName())) {
        registrations++;
      }
      held.put(definition.getName(), definition);
    }

    @Override
    public synchronized boolean unregister(String name) {
      if (held.remove(name) != null) {
        unregistrations++;
        return true;
      }
      return false;
    }

    @Override
    public synchronized List<InterceptorDefinition> getInterceptorsForClass(String className) {
      return new ArrayList<InterceptorDefinition>(held.values());
    }

    @Override
    public synchronized List<InterceptorDefinition> getAllDefinitions() {
      return new ArrayList<InterceptorDefinition>(held.values());
    }

    synchronized InterceptorDefinition only() {
      assertEquals(1, held.size(), "exactly one definition is held, saw " + held);
      return held.values().iterator().next();
    }

    synchronized String onlyName() {
      return only().getName();
    }

    synchronized int size() {
      return held.size();
    }
  }

  static final class CountingSink
      implements java.util.function.Consumer<ConsoleHookSync.PullOutcome> {
    final AtomicInteger count = new AtomicInteger();
    volatile ConsoleHookSync.PullOutcome last;

    @Override
    public void accept(ConsoleHookSync.PullOutcome outcome) {
      last = outcome;
      count.incrementAndGet();
    }
  }

  static void awaitAtLeast(java.util.function.IntSupplier probe, int want, long ms)
      throws InterruptedException {
    long deadline = System.currentTimeMillis() + ms;
    while (System.currentTimeMillis() < deadline) {
      if (probe.getAsInt() >= want) {
        return;
      }
      Thread.sleep(5);
    }
    fail("expected at least " + want + " call(s), saw " + probe.getAsInt());
  }

  static void awaitAtLeastMillis(java.util.function.BooleanSupplier condition, long ms)
      throws InterruptedException {
    long deadline = System.currentTimeMillis() + ms;
    while (System.currentTimeMillis() < deadline) {
      if (condition.getAsBoolean()) {
        return;
      }
      Thread.sleep(5);
    }
    fail("condition did not hold within " + ms + "ms");
  }

  static int threadsNamed(String name) {
    int found = 0;
    for (Thread thread : Thread.getAllStackTraces().keySet()) {
      if (thread.getName().equals(name) && thread.isAlive()) {
        found++;
      }
    }
    return found;
  }

  /** A stopped executor's thread leaves the thread set a moment later, not synchronously. */
  static boolean awaitNoThread(String name, long ms) throws InterruptedException {
    long deadline = System.currentTimeMillis() + ms;
    while (System.currentTimeMillis() < deadline) {
      if (threadsNamed(name) == 0) {
        return true;
      }
      Thread.sleep(10);
    }
    return false;
  }
}
