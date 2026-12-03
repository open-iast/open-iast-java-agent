package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.taint.TaintBridge;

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
      StackTraceElement caller = callerFrame();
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
          caller == null ? null : caller.getClassName(),
          caller == null ? null : caller.getMethodName(),
          caller == null ? -1 : caller.getLineNumber(),
          traceId,
          spanId);
    } catch (Throwable ignored) {
      // An observer must not break the sink hook that called it.
    }
  }

  /** The first non-engine, non-library frame: the application code that reached the sink. */
  private static StackTraceElement callerFrame() {
    StackTraceElement[] frames = new Throwable().getStackTrace();
    for (StackTraceElement frame : frames) {
      String className = frame.getClassName();
      if (isInternal(className) || isLibrary(className)) {
        continue;
      }
      return frame;
    }
    return null;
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
    return className.startsWith("java.")
        || className.startsWith("javax.")
        || className.startsWith("jdk.")
        || className.startsWith("sun.")
        || className.startsWith("com.sun.")
        || className.startsWith("net.bytebuddy.")
        || className.startsWith("org.eclipse.jetty.")
        || className.startsWith("org.h2.")
        // The base's own plugins sit between the application and the sink (the JDBC plugin's
        // advice calls SqlExecutionSink). Skipping them here lets the finding point at the
        // application frame instead of at the base's interceptor.
        || className.startsWith("com.github.cc11001100.weavergirl.plugins.")
        || className.startsWith("com.github.cc11001100.weavergirl.core.");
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
