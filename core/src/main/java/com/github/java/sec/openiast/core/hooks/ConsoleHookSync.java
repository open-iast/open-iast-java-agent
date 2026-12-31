package com.github.java.sec.openiast.core.hooks;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.InterceptorDefinition;
import com.github.cc11001100.weavergirl.api.pointcut.Pointcut;
import com.github.cc11001100.weavergirl.api.pointcut.PointcutExpression;
import com.github.cc11001100.weavergirl.api.pointcut.PointcutParser;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Keeps this agent's cut-points in sync with the console: one pull at startup, then a timed pull
 * whose answer is applied as a hot reload.
 *
 * <p>The sync works on <em>what changed</em>: each rule the console sends is parsed by the base's
 * {@link PointcutParser} (a parse failure is reported, never applied), then compared by id and
 * version against the rule this agent already applied. A new rule registers a definition; a
 * changed rule unregisters the old one and registers the new; a rule the console no longer sends
 * is unregistered. The registry is the base's own, so registration triggers the base's reweave and
 * unregistration withdraws the hook — no product-side bytecode work.
 *
 * <p>Advice: a console rule carries the base's {@code AdviceMode} name or a product advice tag
 * ({@code iast-source}, {@code iast-sink}, …). An unknown tag is reported and the rule skipped,
 * because a wrong guess is worse than no hook.
 *
 * @since 0.1.0
 */
public final class ConsoleHookSync {

  /**
   * How one pull went, so the caller can narrate it. A pull that finds nothing new is not a
   * change and must not be told as "0 change(s) at version N", where N is the version the agent
   * already answered 304 for — that line reads as "the edit was delivered and did nothing",
   * which is exactly the wrong diagnosis when a rule really did go missing.
   *
   * <p>Fields, all after the pull: {@code notModified} is the console's 304 (nothing applied, the
   * version unchanged); {@code version} is what the agent holds now (meaningless for a 304);
   * {@code changes} counts definitions registered, re-registered or withdrawn; {@code active}
   * counts the console rules this agent holds applied; {@code lastRejection} is the rule last
   * refused for a bad pointcut or an unknown advice, or null.
   */
  public static final class PullOutcome {
    public final boolean notModified;
    public final int version;
    public final int changes;
    public final int active;
    public final String lastRejection;

    PullOutcome(boolean notModified, int version, int changes, int active, String lastRejection) {
      this.notModified = notModified;
      this.version = version;
      this.changes = changes;
      this.active = active;
      this.lastRejection = lastRejection;
    }

    @Override
    public String toString() {
      if (notModified) {
        return "304, unchanged at version " + version + ", " + active + " rule(s) active";
      }
      return "applied " + changes + " change(s), " + active + " rule(s) active at version "
          + version + (lastRejection == null ? "" : "; last refusal: " + lastRejection);
    }
  }

  /**
   * Where a pull's answer comes from: the console client in production, a scripted answer in a
   * test. Kept as a seam so the apply/compare/withdraw rules can be exercised without a socket,
   * including the answers a real console only produces on a bad day (a 500, a timeout).
   */
  public interface Source {
    /**
     * @param knownVersionTag what the agent holds, or null on the first pull
     * @return the answer, or null for 304
     */
    ConsoleHookClient.Fetch fetch(String knownVersionTag) throws java.io.IOException;
  }

  /** How the agent turns one console rule into a base interceptor. */
  public interface AdviceFactory {
    /**
     * @param rule the console's rule
     * @return the interceptor, or null when this rule's advice is unknown (reported by the sync)
     */
    Interceptor advice(HookRule rule);
  }

  private final Source client;
  private final InterceptorRegistry registry;
  private final AdviceFactory adviceFactory;
  private final String ruleNamePrefix;

  /** Rules currently applied, by console id: the applied version and the definition name. */
  private final Map<Long, Applied> applied = new LinkedHashMap<Long, Applied>();
  /** Serialises pulls; separate from {@code this} so stop() does not deadlock with a tick. */
  private final Object pullGuard = new Object();
  /** Owned by the timer thread only; read here so a failed tick can report why. */
  private volatile long consecutiveErrors;
  private volatile HookPullPacing pacing;
  /** The delay the timer last armed with (operator diagnostics; 0 before the first tick). */
  private volatile long lastDelayMs;
  private volatile String etag;
  private volatile ScheduledExecutorService scheduler;
  private volatile int version;

  private static final class Applied {
    final int version;
    final String definitionName;

    Applied(int version, String definitionName) {
      this.version = version;
      this.definitionName = definitionName;
    }
  }

  /**
   * @param client the console client (already authenticated)
   * @param registry the base's registry this agent registers into
   * @param adviceFactory turns a rule's advice into the interceptor
   * @param ruleNamePrefix a namespace for this agent's console rules, so they never collide with
   *     rule-pack definitions
   */
  public ConsoleHookSync(
      ConsoleHookClient client,
      InterceptorRegistry registry,
      AdviceFactory adviceFactory,
      String ruleNamePrefix) {
    this(client::fetch, registry, adviceFactory, ruleNamePrefix);
  }

  /**
   * The same sync over any source — used by tests to script the answers a real console only gives
   * on a bad day (a 503, a timeout, a body that is not JSON).
   *
   * @param client where the answers come from
   * @param registry the base's registry this agent registers into
   * @param adviceFactory turns a rule's advice into the interceptor
   * @param ruleNamePrefix a namespace for this agent's console rules
   */
  public ConsoleHookSync(
      Source client,
      InterceptorRegistry registry,
      AdviceFactory adviceFactory,
      String ruleNamePrefix) {
    this.client = client;
    this.registry = registry;
    this.adviceFactory = adviceFactory;
    this.ruleNamePrefix = ruleNamePrefix;
  }

  /**
   * One pull now, applied as a hot reload.
   *
   * @return what this pull did, for the caller's log line
   */
  public PullOutcome syncNow() throws java.io.IOException {
    // One pull at a time: the timer and a caller (the startup pull) can overlap on the first
    // tick, and two applies racing on `applied` would register a definition twice. This is a
    // separate guard from `this` so stop() can wait for an in-flight tick without deadlocking
    // against it.
    synchronized (pullGuard) {
      ConsoleHookClient.Fetch fetch = client.fetch(etag);
      if (fetch == null) {
        return new PullOutcome(true, version, 0, applied.size(), lastRejection); // 304
      }
      int changes = apply(fetch);
      etag = fetch.etag();
      version = fetch.version();
      return new PullOutcome(false, version, changes, applied.size(), lastRejection);
    }
  }

  /** Start the timed pull; {@code periodMs} of 0 disables it. */
  public synchronized void start(long periodMs) {
    start(periodMs, null);
  }

  /** Start the timed pull with pacing and no callback. */
  public synchronized void start(HookPullPacing pacing) {
    start(pacing, (java.util.function.Consumer<PullOutcome>) null);
  }

  /**
   * Start the timed pull and hand every pull that was not a 304 to {@code onTouched}, on the
   * timer thread, so a caller can record the hot reload without the sync depending on a logger.
   *
   * @param periodMs the pull period; 0 disables the timer
   * @param onTouched what to do with a pull that changed something, or null for silence
   */
  public synchronized void start(long periodMs, java.util.function.Consumer<PullOutcome> onTouched) {
    if (periodMs <= 0) {
      return;
    }
    start(HookPullPacing.fixed(periodMs), onTouched);
  }

  /**
   * Start the timed pull with pacing: the delay after each pull is {@link
   * HookPullPacing#delayAfter(long) the pacing's}, so a failing console is retried ever more
   * slowly and a recovered one is pulled on its normal period again.
   *
   * <p>The first pull happens immediately, as before; the timer then re-arms itself one delay at a
   * time rather than using a fixed schedule, because a fixed schedule cannot grow or shrink.
   *
   * @param pacing the periods and jitter; its period must be positive
   * @param onTouched what to do with a pull that changed something, or null for silence
   */
  public synchronized void start(
      HookPullPacing pacing, java.util.function.Consumer<PullOutcome> onTouched) {
    if (pacing == null || pacing.periodMs() <= 0 || scheduler != null) {
      return;
    }
    this.pacing = pacing;
    scheduler =
        Executors.newSingleThreadScheduledExecutor(
            runnable -> {
              Thread thread = new Thread(runnable, "open-iast-hook-sync");
              thread.setDaemon(true);
              return thread;
            });
    scheduler.execute(() -> tick(pacing, onTouched));
  }

  /**
   * One timed pull, then re-arm with the pacing's next delay.
   *
   * <p>A console that is unreachable is not a reason to stop the timer: the next tick tries again,
   * after a longer wait. The agent keeps serving the rules it already has, and close() stops the
   * chain by nulling the scheduler — a tick that finds it null does not re-arm.
   */
  private void tick(HookPullPacing pacing, java.util.function.Consumer<PullOutcome> onTouched) {
    boolean reachedConsole;
    try {
      PullOutcome outcome = syncNow();
      reachedConsole = true;
      if (!outcome.notModified && onTouched != null) {
        onTouched.accept(outcome);
      }
    } catch (Throwable failed) {
      reachedConsole = false;
      errors++;
    }
    consecutiveErrors = reachedConsole ? 0 : consecutiveErrors + 1;
    ScheduledExecutorService going = scheduler;
    if (going == null) {
      return; // stop() ran while this tick was in flight
    }
    long delay = pacing.delayAfter(consecutiveErrors);
    lastDelayMs = delay;
    try {
      going.schedule(() -> tick(pacing, onTouched), delay, TimeUnit.MILLISECONDS);
    } catch (java.util.concurrent.RejectedExecutionException stopping) {
      // shutdown() between the null check and the schedule; the timer is going away.
    }
  }

  /**
   * Stop the timer (the plugin is going away).
   *
   * <p>Graceful rather than abrupt: a tick already in flight is allowed to finish, so once this
   * returns no pull can register a definition behind the caller's back — the plugin's close()
   * calls stop() and then withdrawAll(), and an interrupted apply would defeat that order.
   * shutdownNow() is only the fallback, after the grace period.
   */
  public synchronized void stop() {
    if (scheduler == null) {
      return;
    }
    ScheduledExecutorService going = scheduler;
    scheduler = null; // a concurrent tick sees this and does not resurrect the timer
    going.shutdown();
    try {
      if (!going.awaitTermination(5, TimeUnit.SECONDS)) {
        going.shutdownNow();
      }
    } catch (InterruptedException interrupted) {
      going.shutdownNow();
      Thread.currentThread().interrupt();
    }
  }

  /** Withdraw every rule this sync applied. */
  public synchronized void withdrawAll() {
    synchronized (pullGuard) {
      for (Applied a : applied.values()) {
        try {
          registry.unregister(ruleNamePrefix + a.definitionName);
        } catch (Throwable ignored) {
          // A registry that already dropped the definition is fine.
        }
      }
      applied.clear();
    }
  }

  private int apply(ConsoleHookClient.Fetch fetch) {
    int changes = 0;
    // The refusal is per answer: an operator reading "applied 1 change(s); last refusal: X" must
    // not be told about a rule X the console stopped sending days ago.
    lastRejection = null;
    Map<Long, HookRule> incoming = new LinkedHashMap<Long, HookRule>();
    for (HookRule rule : fetch.rules()) {
      if (rule.enabled() && rule.pointcut() != null && !rule.pointcut().isEmpty()) {
        incoming.put(rule.id(), rule);
      }
    }
    // Withdraw rules the console no longer sends (a delete or a disable).
    for (Map.Entry<Long, Applied> e : new ArrayList<Map.Entry<Long, Applied>>(applied.entrySet())) {
      if (!incoming.containsKey(e.getKey())) {
        withdraw(e.getKey());
        changes++;
      }
    }
    // Register or re-register changed rules.
    for (HookRule rule : incoming.values()) {
      Applied current = applied.get(rule.id());
      if (current != null && current.version == rule.version()) {
        continue; // unchanged
      }
      Interceptor interceptor = adviceFactory.advice(rule);
      if (interceptor == null) {
        lastRejection = rule.name() + ": unknown adviceMode " + rule.adviceMode();
        skippedUnknownAdvice++;
        continue;
      }
      try {
        PointcutExpression expression = PointcutParser.getInstance().parse(rule.pointcut());
        Pointcut pointcut = expression.toPointcut();
        if (pointcut == null) {
          parseRejects++;
          continue;
        }
        if (current != null) {
          registry.unregister(ruleNamePrefix + current.definitionName);
        }
        String definitionName = ruleNamePrefix + "hook-" + rule.id();
        InterceptorDefinition definition = new InterceptorDefinition(definitionName, pointcut, interceptor);
        registry.register(definition);
        applied.put(rule.id(), new Applied(rule.version(), "hook-" + rule.id()));
        changes++;
        lastApplied = rule.name();
      } catch (Throwable rejected) {
        lastRejection = rule.name() + ": " + rejected.getMessage();
        parseRejects++;
      }
    }
    return changes;
  }

  private void withdraw(long id) {
    Applied current = applied.remove(id);
    if (current != null) {
      try {
        registry.unregister(ruleNamePrefix + current.definitionName);
      } catch (Throwable ignored) {
        // Already gone.
      }
    }
  }

  public int version() {
    return version;
  }

  public int appliedRules() {
    return applied.size();
  }

  private volatile long errors;
  private volatile long parseRejects;
  /** The last refused rule's reason (operator diagnostics; null when the last pull was clean). */
  private volatile String lastRejection;
  /** The last rule name applied (operator diagnostics). */
  private volatile String lastApplied;
  private volatile long skippedUnknownAdvice;

  public long errors() {
    return errors;
  }

  public long rejectedParses() {
    return parseRejects;
  }

  public long skippedUnknownAdvice() {
    return skippedUnknownAdvice;
  }

  /** The last refused rule and why (a bad pointcut, unknown advice), or null. */
  public String lastRejection() {
    return lastRejection;
  }

  /** The last rule applied, or null before the first successful pull. */
  public String lastApplied() {
    return lastApplied;
  }

  /**
   * How many pulls have failed in a row since the last one that reached the console.
   *
   * @return the run length; 0 after a good pull, and while the timer is not running
   */
  public long consecutiveErrors() {
    return consecutiveErrors;
  }

  /**
   * The delay the timer last armed with, after backoff and jitter.
   *
   * <p>Both halves are invisible from outside otherwise: a fleet slowed to a fifteen-minute retry
   * because a console has been down for an hour must be able to say so, and a jittered fleet must
   * be able to prove the spread rather than having it inferred from call counts.
   *
   * @return the delay in milliseconds, or 0 before the first tick
   */
  public long lastDelayMs() {
    return lastDelayMs;
  }

  /** The pacing this sync's timer was started with, or null when it is not running. */
  public HookPullPacing pacing() {
    return pacing;
  }
}
