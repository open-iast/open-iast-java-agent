package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintRange;
import com.github.java.sec.openiast.common.Finding;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SinkEntry;

/**
 * The interceptor a sink rule becomes: after the matched method runs, ask the engine whether any
 * of the configured arguments (every argument by default) carries taint, and if so report a
 * product finding.
 *
 * <p>Sink labels are what the catalogue keys on: {@code xss}, {@code ssrf}, {@code template},
 * {@code deserialization}, {@code path-traversal}, … Each gets a rule id and severity from the
 * catalogue. For a sink whose label the base also reports itself ({@code command-execution}), the
 * base's own advice fires first and this interceptor's duplicate is suppressed by the store's
 * dedupe key.
 *
 * <p>Slice attribution here is whole-value: the base's slice arithmetic is internal to its JDK
 * advice, and a product sink's arguments are not strings the base propagated. Reporting the value
 * that reached the sink as one slice is the honest answer.
 */
final class SinkInterceptor implements Interceptor {

  private final String ruleId;
  private final String sinkKind;
  private final int[] argumentIndexes; // empty means every argument
  private final SinkCatalog catalogue;
  private final FindingReporter reporter;

  SinkInterceptor(
      String ruleId,
      String sinkKind,
      int[] argumentIndexes,
      SinkCatalog catalogue,
      FindingReporter reporter) {
    this.ruleId = ruleId;
    this.sinkKind = sinkKind;
    this.argumentIndexes = argumentIndexes;
    this.catalogue = catalogue;
    this.reporter = reporter;
  }

  @Override
  public void after(com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation inv) {
    try {
      reportIfTainted(inv);
    } catch (Throwable ignored) {
      // A sink hook must never fail the call it observes.
    }
  }

  private void reportIfTainted(com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation inv) {
    Object[] arguments = inv.getArguments();
    if (arguments == null || arguments.length == 0) {
      return;
    }
    if (argumentIndexes.length == 0) {
      for (Object argument : arguments) {
        if (Taint.isTainted(argument)) {
          report(argument, inv);
          return;
        }
      }
    } else {
      for (int index : argumentIndexes) {
        if (index >= 0 && index < arguments.length && Taint.isTainted(arguments[index])) {
          report(arguments[index], inv);
          return;
        }
      }
    }
  }

  private void report(Object taintedValue, com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation inv) {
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
