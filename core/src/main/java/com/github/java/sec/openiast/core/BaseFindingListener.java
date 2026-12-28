package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import com.github.cc11001100.weavergirl.api.util.ThreadStacks;

/**
 * Receives the base's findings on the one object every class loader shares: {@link TaintBridge}.
 *
 * <p>The base's taint engine lives on the <em>bootstrap</em> loader — {@code TaintBridge},
 * {@code TaintPropagation} and {@code TaintConcat} are appended there by the taint runtime so
 * {@code java.lang.String} advice and application classes can use the same store. Everything
 * else in the base (the event publisher, the servlet plugin, this plugin) is loaded by an
 * application or plugin loader, and each of those loaders can end up with its own copy of
 * {@code InterceptorEventPublisher}. A listener registered on the publisher therefore may never
 * see findings published by a copy it is not on — which is what happened here: the plugin's
 * listener saw {@code request} and {@code trace} events but never the {@code iast-finding} events
 * the same engine published.
 *
 * <p>{@link TaintBridge#addObserver} is the interface the base's own {@code TaintFindings} uses,
 * and it is stored on the bootstrap singleton, so an observer registered here is woken for every
 * sink the engine fires, from any thread and any loader. This class therefore reports findings
 * straight from the engine's callback and does not depend on the event bus at all.
 *
 * <p>It computes the application call site itself (the same skip rules the base uses: drop the
 * taint API's own frames and JDK/framework frames) and reads the current trace/span from the
 * span the request thread is executing under.
 */
final class BaseFindingListener implements TaintBridge.SinkObserver {

  /** Frames to skip when locating the application call site: the taint engine's own bookkeeping. */
  private static final String[] INTERNAL_PREFIXES = {
    "com.github.cc11001100.weavergirl.api.taint.",
    "com.github.java.sec.openiast.core.",
  };

  private final FindingReporter reporter;

  BaseFindingListener(FindingReporter reporter) {
    this.reporter = reporter;
  }

  @Override
  public void onFinding(String sourceLabel, String sinkKind, String argument, int start, int end) {
    try {
      // Fold the base's own sinks (jdbc SQL, command execution) into the execution subgraph.
      StoreEngine engine = StoreEngine.current();
      if (engine != null) {
        engine.onBaseFinding(sourceLabel, sinkKind, argument, start, end);
      }
      // The sink interceptor that emitted this already resolved the call site from its
      // invocation (the base's opt-in lazy capture) and left it in a thread-local for us; only a
      // sink the base itself fires (JDBC, command) arrives without one and needs our own walk.
      CallSiteTracker.CallSite callSite = CallSiteTracker.peek();
      String callerClass;
      String callerMethod;
      int callerLine;
      if (callSite != null) {
        callerClass = callSite.className;
        callerMethod = callSite.methodName;
        callerLine = callSite.lineNumber;
      } else {
        StackTraceElement caller = callerFrame();
        callerClass = caller == null ? null : caller.getClassName();
        callerMethod = caller == null ? null : caller.getMethodName();
        callerLine = caller == null ? -1 : caller.getLineNumber();
      }
      String traceId = null;
      String spanId = null;
      try {
        com.github.cc11001100.weavergirl.api.tracing.SpanContext span =
            com.github.cc11001100.weavergirl.api.tracing.Tracer.getCurrentSpan();
        if (span != null) {
          traceId = span.getTraceId();
          spanId = span.getSpanId();
        }
      } catch (Throwable ignored) {
        // Trace correlation is best-effort; a finding without ids is still a finding.
      }
      reporter.gradeBaseEvent(
          sourceLabel,
          sinkKind,
          argument,
          start,
          end,
          callerClass,
          callerMethod,
          callerLine,
          traceId,
          spanId);
    } catch (Throwable ignored) {
      // An observer must not break the sink hook that called it.
    }
  }

  /** The first non-engine, non-library frame: the application code that reached the sink. */
  private static StackTraceElement callerFrame() {
    CallSiteTracker.recordFallbackWalk();
    return callerFrame(fallbackFrames());
  }

  /**
   * The frames a finding's fallback scan reads: a bounded capture, not a whole-stack {@code
   * Throwable}.
   *
   * <p>Only a sink the base fires itself (JDBC, command execution) or a synthetic emit reaches this
   * path; a product sink carries its invocation's call site. Those emits can still sit under a
   * several-hundred-frame framework stack, and a full trace grew with depth (28 µs at 200 frames,
   * 79 µs at 600, measured in {@link ThreadStacks}). The base's bounded capture stops at
   * {@link #CALLER_CAPTURE_BUDGET} frames, so this costs a flat walk instead. The budget is the
   * base's default search budget, the same window the base's own caller search reads — a caller
   * deeper than that is past the answer, not before it.
   */
  static StackTraceElement[] fallbackFrames() {
    return ThreadStacks.capture(CALLER_CAPTURE_BUDGET);
  }

  /** The frames a fallback scan reads; see {@link #fallbackFrames()}. */
  static final int CALLER_CAPTURE_BUDGET = ThreadStacks.defaultSearchBudget();

  /**
   * The application frame to name, preferring one that carries a source line.
   *
   * <p>A sink woven into a method's own body fires at that method's <em>entry</em>, where the
   * class file has no line number, so the first application frame of such an emit is the sink
   * method itself with line {@code -1} (measured: {@code ResponseWriterBean.write(-1)} for the XSS
   * sensor, {@code OrderDao.findById(-1)} for a synthetic IDOR emit). Reporting that frame gives a
   * finding a developer cannot navigate to and hides the real call site one frame below it, so a
   * frame is only taken when it has a line; a stack of nothing but {@code -1} frames still reports
   * the first one as before rather than nothing.
   */
  static StackTraceElement callerFrame(StackTraceElement[] frames) {
    StackTraceElement firstApplication = null;
    for (StackTraceElement frame : frames) {
      String className = frame.getClassName();
      if (isInternal(className) || isLibrary(className)) {
        continue;
      }
      if (firstApplication == null) {
        firstApplication = frame;
      }
      if (frame.getLineNumber() >= 0) {
        return frame;
      }
    }
    return firstApplication;
  }

  private static boolean isInternal(String className) {
    for (String prefix : INTERNAL_PREFIXES) {
      if (className.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  private static boolean isLibrary(String className) {
    // The base's own rule covers the JDK/library prefixes (java., javax., jdk., sun., com.sun.,
    // net.bytebuddy., the test harnesses) and its exact-name machinery (the bounded capture's own
    // entry frame among them), so this only adds what the base cannot know: the frameworks this
    // demo runs under, the base's plugin tree, and two whole product/base trees.
    return className.startsWith("org.eclipse.jetty.")
        || className.startsWith("org.h2.")
        // The base's own plugins sit between the application and the sink (the JDBC plugin's
        // advice calls SqlExecutionSink). Skipping them here lets the finding point at the
        // application frame instead of at the base's interceptor.
        || className.startsWith("com.github.cc11001100.weavergirl.plugins.")
        || className.startsWith("com.github.cc11001100.weavergirl.core.")
        || ThreadStacks.isInfrastructure(className);
  }

  /** Registers this observer on the shared bridge; returns it so the plugin can remove it later. */
  static BaseFindingListener install(FindingReporter reporter) {
    BaseFindingListener observer = new BaseFindingListener(reporter);
    TaintBridge.addObserver(observer);
    return observer;
  }

  static void uninstall(BaseFindingListener observer) {
    if (observer != null) {
      TaintBridge.removeObserver(observer);
    }
  }
}
