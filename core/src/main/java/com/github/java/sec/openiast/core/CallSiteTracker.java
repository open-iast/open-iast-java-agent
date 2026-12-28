package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.util.ThreadStacks;

/**
 * Carries the sink invocation's call site from the interceptor that already has it to the code that
 * actually emits the finding.
 *
 * <p>The base hands a sink interceptor the call site for free when its definition opted in
 * ({@link MethodInvocation#getCallerClass()} and its line sibling, filled by one lazy stack walk
 * on first read). But the emit path does not go straight from {@link SinkInterceptor} to a finding
 * — it goes through {@code Taint.sink}, and from there to a {@link BaseFindingListener} registered
 * as a sink observer, which has no {@code MethodInvocation} to ask. Before this holder that
 * listener walked the whole stack itself on every sink hit, whether or not the sink ended up
 * reporting: the exact cost the base's opt-in capture exists to avoid.
 *
 * <p>{@code Taint.sink} is synchronous on the calling thread, so the observer runs before
 * {@link SinkInterceptor} returns. The interceptor therefore drops the call site in a thread-local,
 * emits, and clears it; the listener read it inside the emit. A thread-local rather than passing it
 * through the base's signature keeps this at the product layer — the base's emit is not ours to
 * extend.
 *
 * <p>Scope is the current sink call, not the request: an observer only reads what the interceptor
 * just set, and a value that reaches a base sink (the JDBC or command plugin) without going through
 * {@link SinkInterceptor} finds nothing here and falls back to the listener's own walk.
 */
final class CallSiteTracker {

  /** The call site one sink invocation wants its findings to name. */
  static final class CallSite {
    final String className;
    final String methodName;
    final int lineNumber;

    CallSite(String className, String methodName, int lineNumber) {
      this.className = className;
      this.methodName = methodName;
      this.lineNumber = lineNumber;
    }

    boolean isUsable() {
      return className != null && !className.isEmpty();
    }
  }

  private static final ThreadLocal<CallSite> CURRENT = new ThreadLocal<CallSite>();

  /**
   * How many findings had to fall back to the listener's own stack walk because the emitting path
   * carried no invocation call site (a base sink, a woven sensor, a synthetic emit).
   *
   * <p>Exposed so a test can assert the hot path did not regress into walking on every sink hit:
   * the whole point of the base's opt-in capture is that a sink which never reports pays nothing,
   * and a reintroduced unconditional trace would show up here as a count equal to the sink hits.
   */
  private static final java.util.concurrent.atomic.AtomicLong FALLBACK_WALKS =
      new java.util.concurrent.atomic.AtomicLong();

  private CallSiteTracker() {}

  /** Records that one finding had no carried call site and used the listener's fallback walk. */
  static void recordFallbackWalk() {
    FALLBACK_WALKS.incrementAndGet();
  }

  /** The fallback walks so far; see {@link #recordFallbackWalk()}. */
  static long fallbackWalks() {
    return FALLBACK_WALKS.get();
  }

  /**
   * Records the call site the invocation already resolved, or clears the slot when it has none.
   *
   * <p>Returns the previously held call site so a nested sink (an interceptor's own reporting
   * reaching another woven sink) restores what the outer call had rather than leaving it cleared.
   */
  static CallSite install(MethodInvocation invocation) {
    CallSite previous = CURRENT.get();
    CallSite next = callSiteOf(invocation);
    if (next == null) {
      CURRENT.remove();
    } else {
      CURRENT.set(next);
    }
    return previous;
  }

  static void restore(CallSite previous) {
    if (previous == null) {
      CURRENT.remove();
    } else {
      CURRENT.set(previous);
    }
  }

  /**
   * The call site the invocation carries, or {@code null} when it has not been resolved.
   *
   * <p>Reading {@code getCallerClass()} is what triggers the base's deferred walk, so this is only
   * called by an interceptor whose definition opted into call-site tracking — otherwise there is
   * no walk to trigger and the fields stay empty by design.
   */
  private static CallSite callSiteOf(MethodInvocation invocation) {
    Class<?> callerClass = invocation.getCallerClass();
    if (callerClass == null) {
      return null;
    }
    int line = invocation.getCallerLineNumber();
    CallSite site =
        new CallSite(callerClass.getName(), invocation.getCallerMethodName(), line);
    return site.isUsable() ? site : null;
  }

  static CallSite peek() {
    return CURRENT.get();
  }

  static void clearThread() {
    CURRENT.remove();
  }

  /**
   * Installs the product's caller resolver on the base's deferred-capture hook.
   *
   * <p>The base ships a resolver that skips the woven target and the base's own machinery, but not
   * the product's: the first application frame it meets for a sensor sink is this class (the
   * interceptor calls in from here), so a finding would name {@code CallSiteTracker}. Measured once
   * the harness wove a real class: {@code expected <...SinkEndToEndTest> but was
   * <...CallSiteTracker>}. The demo did not show it because the collector plugin's loader cannot
   * see this class at all, so it was skipped as "not the application" by accident.
   *
   * <p>Replacing the resolver is the base's supported seam ({@link
   * MethodInvocation#setCallerResolver}), not a change to its behaviour: the resolver is a static
   * the advice consults exactly once per invocation, and the product's rule ("the first frame
   * outside the engine, the base and this product") is the one an IAST finding needs. The walk is
   * still the base's bounded {@link ThreadStacks#firstMatching}, so no frame budget is lost.
   *
   * <p>Applies once, when the plugin initialises; a second call is a no-op.
   */
  static void installResolver() {
    if (RESOLVER_INSTALLED) {
      return;
    }
    synchronized (CallSiteTracker.class) {
      if (RESOLVER_INSTALLED) {
        return;
      }
      RESOLVER_INSTALLED = true;
    }
    MethodInvocation.setCallerResolver(
        new MethodInvocation.CallerResolver() {
          @Override
          public void resolve(MethodInvocation invocation) {
            Class<?> target = invocation.getTargetClass();
            StackTraceElement frame =
                applicationFrame(target == null ? null : target.getName());
            invocation.setCaller(
                loadQuietly(frame == null ? null : frame.getClassName()),
                frame == null ? null : frame.getMethodName(),
                frame == null ? -1 : frame.getLineNumber());
          }
        });
  }

  private static volatile boolean RESOLVER_INSTALLED;

  /**
   * Loads the caller class by name without throwing.
   *
   * <p>Deliberately does not initialize: a finding must not run the caller's static initialiser.
   * A loader that cannot see the class leaves the name unrecorded rather than failing the capture;
   * the line and method still give a developer the place.
   */
  private static Class<?> loadQuietly(String className) {
    if (className == null) {
      return null;
    }
    try {
      return Class.forName(
          className, false, Thread.currentThread().getContextClassLoader());
    } catch (Throwable hidden) {
      return null;
    }
  }

  /**
   * The first frame {@code ThreadStacks.isInfrastructure} considers the application's, with the
   * names the base could not know: the woven target (the advice runs inside it) and this product's
   * own classes the walk passes through.
   *
   * <p>The product names are exact, not the package: an application class may live in this
   * package legitimately — the test fixture that weaves itself lives here — and a prefix rule would
   * hide it. That is the same lesson the base's own machinery list records ("matched exactly,
   * never by package prefix"), and it is the rule the finding's own frame walk already uses in
   * {@link BaseFindingListener}.
   */
  static StackTraceElement applicationFrame(String targetClassName) {
    return ThreadStacks.firstMatching(new TargetAwareFilter(targetClassName), DEFAULT_BUDGET);
  }

  /** The base's default frame budget; see {@link ThreadStacks#defaultSearchBudget()}. */
  private static final int DEFAULT_BUDGET = ThreadStacks.defaultSearchBudget();

  /** A filter that skips the woven target and this product's intermediate classes. */
  private static final class TargetAwareFilter implements ThreadStacks.FrameFilter {
    private final String targetClassName;

    TargetAwareFilter(String targetClassName) {
      this.targetClassName = targetClassName;
    }

    @Override
    public boolean accept(String className, String methodName) {
      if (targetClassName != null && targetClassName.equals(className)) {
        return false;
      }
      if (isProductFrame(className)) {
        return false;
      }
      // The base's own rule (libraries, JDK and its machinery, this walk included). Its exact-name
      // list misses some base frames (`InterceptAdvice` measured), so skip the whole base tree too:
      // every base frame between an application and a sink is infrastructure here.
      return !className.startsWith(BASE_PREFIX) && !ThreadStacks.isInfrastructure(className);
    }
  }

  /** The base's whole tree, advice and core included. */
  private static final String BASE_PREFIX = "com.github.cc11001100.weavergirl.";

  /**
   * The product's own intermediate classes: this package's engine that sits between an application
   * and the sink, exactly as the base's machinery sits there.
   */
  private static final String[] PRODUCT_FRAMES = {
    "com.github.java.sec.openiast.core.CallSiteTracker",
    "com.github.java.sec.openiast.core.SinkInterceptor",
    "com.github.java.sec.openiast.core.BaseFindingListener",
    "com.github.java.sec.openiast.core.FindingReporter",
  };

  /** Whether {@code className} is one of the product's intermediate classes (nested included). */
  private static boolean isProductFrame(String className) {
    for (String frame : PRODUCT_FRAMES) {
      if (className.equals(frame)
          || (className.length() > frame.length()
              && className.charAt(frame.length()) == '$'
              && className.startsWith(frame))) {
        return true;
      }
    }
    return false;
  }
}
