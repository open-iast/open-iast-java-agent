package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintRange;
import com.github.java.sec.openiast.common.Finding;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SinkEntry;
import com.github.java.sec.openiast.common.TaintPosition;

/**
 * The interceptor a sink rule becomes: after the matched method runs, ask the engine whether any
 * of the {@link TaintPosition}s the rule names carries taint, and if so report a product finding.
 *
 * <p>A position is the receiver ({@code O}), a zero-based parameter ({@code P0}/{@code P1}/…), or
 * (for a source, not here) the return value. A rule that names no position means "every argument":
 * the common case for a SQL statement builder. Naming a position is how a rule says "only the
 * second parameter is the sink payload", which a bare boolean cannot.
 *
 * <p>Sink labels are what the catalogue keys on ({@code xss}, {@code ssrf}, {@code template},
 * {@code path-traversal}, …). Slice attribution is whole-value: the engine's slice arithmetic is
 * internal to its JDK advice, and a product sink's arguments were not strings the engine
 * propagated, so reporting the value that reached the sink as one slice is the honest answer.
 */
final class SinkInterceptor implements Interceptor {

  private final String ruleId;
  private final String sinkKind;
  private final java.util.List<TaintPosition> positions; // empty means every argument
  private final SinkCatalog catalogue;
  private final FindingReporter reporter;

  SinkInterceptor(
      String ruleId,
      String sinkKind,
      java.util.List<TaintPosition> positions,
      SinkCatalog catalogue,
      FindingReporter reporter) {
    this.ruleId = ruleId;
    this.sinkKind = sinkKind;
    this.positions = positions == null ? java.util.Collections.<TaintPosition>emptyList() : positions;
    this.catalogue = catalogue;
    this.reporter = reporter;
  }

  @Override
  public void after(MethodInvocation inv) {
    try {
      reportIfTainted(inv);
    } catch (Throwable ignored) {
      // A sink hook must never fail the call it observes.
    }
  }

  private void reportIfTainted(MethodInvocation inv) {
    Object tainted = firstTaintedPosition(inv);
    if (tainted != null) {
      report(tainted, inv);
    }
  }

  /** The value at the first named position that carries taint, or null. */
  private Object firstTaintedPosition(MethodInvocation inv) {
    if (positions.isEmpty()) {
      // Every argument: the default sink shape.
      Object[] arguments = inv.getArguments();
      if (arguments == null) {
        return null;
      }
      for (Object argument : arguments) {
        if (Taint.isTainted(argument)) {
          return argument;
        }
      }
      return null;
    }
    for (TaintPosition position : positions) {
      Object value = position.isObject() ? inv.getTarget() : argumentAt(inv, position);
      if (Taint.isTainted(value)) {
        return value;
      }
    }
    return null;
  }

  private static Object argumentAt(MethodInvocation inv, TaintPosition position) {
    if (!position.isParameter()) {
      return null; // a sink cannot read its own return value before it exists
    }
    Object[] arguments = inv.getArguments();
    int index = position.getParameterIndex();
    if (arguments == null || index < 0 || index >= arguments.length) {
      return null;
    }
    return arguments[index];
  }

  private void report(Object taintedValue, MethodInvocation inv) {
    if (reporter == null) {
      return;
    }
    java.util.List<TaintRange> ranges = Taint.ranges(taintedValue);
    String source = ranges.isEmpty() ? null : ranges.get(0).getSource();
    int length = taintedValue instanceof CharSequence ? ((CharSequence) taintedValue).length() : 0;
    SinkEntry entry = catalogue.grade(sinkKind);
    Finding finding =
        Finding.builder()
            .ruleId(entry != null ? entry.getRuleId() : ruleId)
            .kind(RuleKind.SINK)
            .severity(entry != null ? entry.getSeverity() : Severity.HIGH)
            .sinkKind(sinkKind)
            .source(source)
            .argument(String.valueOf(taintedValue))
            .slice(0, length)
            .callSite(
                inv.getTargetClass() == null ? null : inv.getTargetClass().getName(),
                inv.getMethodName(),
                -1)
            .timestampMs(System.currentTimeMillis())
            .description(entry == null ? null : entry.getDescription())
            .build();
    reporter.record(finding);
  }
}
