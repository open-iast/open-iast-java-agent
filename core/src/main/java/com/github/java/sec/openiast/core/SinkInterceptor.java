package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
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
  private final com.github.java.sec.openiast.common.TaintTag[] tags;
  private final com.github.java.sec.openiast.common.TaintTag[] untags;

  SinkInterceptor(
      String ruleId,
      String sinkKind,
      java.util.List<TaintPosition> positions,
      SinkCatalog catalogue,
      FindingReporter reporter) {
    this(ruleId, sinkKind, positions, catalogue, reporter, null, null);
  }

  SinkInterceptor(
      String ruleId,
      String sinkKind,
      java.util.List<TaintPosition> positions,
      SinkCatalog catalogue,
      FindingReporter reporter,
      java.util.List<com.github.java.sec.openiast.common.TaintTag> tags,
      java.util.List<com.github.java.sec.openiast.common.TaintTag> untags) {
    this.ruleId = ruleId;
    this.sinkKind = sinkKind;
    this.positions = positions == null ? java.util.Collections.<TaintPosition>emptyList() : positions;
    this.catalogue = catalogue;
    this.reporter = reporter;
    this.tags = tags == null
        ? null
        : tags.toArray(new com.github.java.sec.openiast.common.TaintTag[0]);
    this.untags = untags == null
        ? null
        : untags.toArray(new com.github.java.sec.openiast.common.TaintTag[0]);
  }

  @Override
  public void after(MethodInvocation inv) {
    try {
      reportIfTainted(inv);
    } catch (Throwable ignored) {
      // A sink hook must never fail the call it observes.
    }
  }

  /**
   * A sink that throws still received the attacker's value: the data reached the sink regardless
   * of whether the call then failed (a bad class name to {@code Class.forName}, a malformed query,
   * a shell that rejected the argument). Report on the exception path too, or a sink whose action
   * naturally fails on the probe payload would never be seen.
   */
  @Override
  public void onException(MethodInvocation inv) {
    try {
      reportIfTainted(inv);
    } catch (Throwable ignored) {
      // See after().
    }
  }

  private void reportIfTainted(MethodInvocation inv) {
    Object tainted = firstExploitablePosition(inv);
    if (tainted != null) {
      report(tainted, inv);
    }
  }

  /** The value at the first named position that is tainted AND passes the tag and content checks. */
  private Object firstExploitablePosition(MethodInvocation inv) {
    if (positions.isEmpty()) {
      // Every argument: the default sink shape.
      Object[] arguments = inv.getArguments();
      if (arguments == null) {
        return null;
      }
      for (Object argument : arguments) {
        if (isExploitable(argument)) {
          return argument;
        }
      }
      return null;
    }
    for (TaintPosition position : positions) {
      Object value = position.isObject() ? inv.getTarget() : argumentAt(inv, position);
      if (isExploitable(value)) {
        return value;
      }
    }
    return null;
  }

  /**
   * A value is exploitable at this sink when it is tainted, its tag set passes the rule's
   * required/disallowed tags (or the vuln table's defaults), and any value-level content check
   * for the sink kind agrees.
   */
  private boolean isExploitable(Object value) {
    if (!Taint.isTainted(value)) {
      return false;
    }
    if (!passesTags(value)) {
      return false;
    }
    return SinkChecker.isExploitable(sinkKind, value);
  }

  private boolean passesTags(Object value) {
    // The base's taint IS the "untrusted" signal: a value reaching here is already tainted, so the
    // required UNTRUSTED tag is satisfied by that fact unless the value explicitly carries a
    // disallowed encoding tag. This is why a raw parameter (no TaintTagStore entry) still fires,
    // and an HTML-encoded one (stamped by a sanitiser) does not.
    java.util.Set<com.github.java.sec.openiast.common.TaintTag> valueTags =
        new java.util.HashSet<com.github.java.sec.openiast.common.TaintTag>(TaintTagStore.tagsOf(value));
    valueTags.add(com.github.java.sec.openiast.common.TaintTag.UNTRUSTED);
    // A rule can carry its own tags/untags; otherwise the sink kind's default tag check applies.
    // An empty array means the rule declared none, so the table decides.
    boolean ruleDeclaresTags =
        (tags != null && tags.length > 0) || (untags != null && untags.length > 0);
    java.util.List<com.github.java.sec.openiast.common.TaintTag> required;
    java.util.List<com.github.java.sec.openiast.common.TaintTag> disallowed;
    if (ruleDeclaresTags) {
      required = tags == null
          ? java.util.Collections.<com.github.java.sec.openiast.common.TaintTag>emptyList()
          : java.util.Arrays.asList(tags);
      disallowed = untags == null
          ? java.util.Collections.<com.github.java.sec.openiast.common.TaintTag>emptyList()
          : java.util.Arrays.asList(untags);
    } else {
      com.github.java.sec.openiast.common.VulnTagTable.TagCheck check =
          VulnTagTableHolder.get().get(sinkKind);
      if (check == null) {
        return true; // no tag rule: taint alone decides
      }
      required = check.required();
      disallowed = check.disallowed();
    }
    for (com.github.java.sec.openiast.common.TaintTag need : required) {
      if (!valueTags.contains(need)) {
        return false;
      }
    }
    for (com.github.java.sec.openiast.common.TaintTag bad : disallowed) {
      if (valueTags.contains(bad)) {
        return false;
      }
    }
    return true;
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
    // Record the flow in the execution subgraph before the one emit path.
    StoreEngine e = StoreEngine.current();
    if (e != null) {
      e.onSink(sinkKind, taintedValue);
      // A sink is the request's natural reporting boundary: write the subgraph captured so far, so
      // a request without a product exit hook still produces its flows.
      e.flushRequest();
      // A sink decision is a boundary-safe point: an emergency memory shrink first (the heap is
      // what matters), then one persistence tick so a long request that has outgrown its budget
      // moves the oldest shapes to disk (opt-in; a no-op otherwise).
      e.tickShrink();
      e.tickPersistence();
    }
    // One emit, one path: Taint.sink asks the base to check and emit. The base publisher notifies
    // the grading listener (which fills the product store) and the collector's observer (which
    // writes the JSONL), so a product sink and the base's own sinks report identically. Building a
    // Finding here and also recording it would double-report. The base's emit already reports one
    // finding per distinct tainted slice, so the product does not have to split the value itself.
    //
    // The invocation's call site rides a thread-local across that synchronous emit: the grading
    // listener has no MethodInvocation of its own, and walking the stack again there would pay for
    // a full trace on every sink hit, reported or not. The definition this interceptor backs opts
    // into call-site tracking, so getCallerClass() has already resolved one walk here.
    CallSiteTracker.CallSite previous = CallSiteTracker.install(inv);
    try {
      Taint.sink(sinkKind, taintedValue);
    } finally {
      CallSiteTracker.restore(previous);
    }
  }
}
