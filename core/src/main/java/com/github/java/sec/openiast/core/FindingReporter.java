package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.java.sec.openiast.common.DefaultRules;
import com.github.java.sec.openiast.common.Finding;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.RulePackLoader;
import com.github.java.sec.openiast.common.RuleSet;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SinkEntry;
import com.github.java.sec.openiast.common.SourceCatalog;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;

/**
 * Grades the findings the base emits and holds the rule pack the core plugin loaded.
 *
 * <p>The base publishes an {@code iast-finding} event for every tainted slice that reaches a sink
 * ({@code sql}, {@code command-execution}, or any product label a hook passes to
 * {@code Taint.sink}) but does not say how bad it is. This reporter listens on the base's event
 * publisher, turns each raw event into a {@link Finding} with the rule id and severity from the
 * sink catalogue, and records it in the {@link FindingStore}. All sinks the product adds go through
 * the same base call, so grading is one path.
 */
public final class FindingReporter {

  private final RuleSet rules;
  private final SinkCatalog sinks;
  private final SourceCatalog sources;
  private final FindingStore store;

  /**
   * Findings already recorded this request whose sink judges the whole value, keyed by
   * {@code (trace, rule, source, sink, call site)}. The base fires one event per tainted slice; a
   * long statement assembled from many request values would otherwise record one finding per slice.
   * The first slice creates the finding; a later slice at the same sink widens it only if it lies
   * outside the recorded span, so the product reports the attacker-controlled union and nothing
   * more. The set is cleared whenever the trace id changes (i.e. a new request).
   */
  private final java.util.Map<String, Finding> merged =
      new java.util.HashMap<String, Finding>();
  private String mergedTrace;

  /**
   * The identity of the request a finding belongs to, used to scope both the merge set and the
   * store's de-duplication.
   *
   * <p>A finding's trace id is the APM span's and is absent when the agent runs without an APM
   * product — no {@code traceparent} to continue, no span started. Falling back to a shared empty
   * string then makes every request look like the first one: the second request's finding hits the
   * first request's merge entry, and {@link FindingStore#record} rejects it as a duplicate of a
   * finding it has already recorded. Measured before this: a bare taint scope replayed three
   * times reported once and dropped the other two.
   *
   * <p>The base opens one taint scope per request, and its id is the request identity the collector
   * already falls back to (see {@code CollectorPlugin}'s {@code scopeIdOfTheCurrentThread}). When
   * neither a span nor a scope exists — a static initialiser, a shim that never went through the
   * servlet plugin — there is genuinely no request boundary, and the empty string is honest.
   */
  private static String requestIdentityOf(String traceId) {
    if (traceId != null) {
      return traceId;
    }
    try {
      long scopeId = com.github.cc11001100.weavergirl.api.taint.Taint.currentScopeId();
      return scopeId == 0L ? "" : "scope:" + scopeId;
    } catch (Throwable absentApi) {
      return "";
    }
  }

  /**
   * The identity a finding is recorded under. {@link Finding#dedupeKey()} prefers the trace id and
   * falls back to the empty string, which collapses distinct requests; this returns the finding
   * with the request identity filled in for the one case the trace id is absent.
   */
  private static Finding withRequestIdentity(Finding finding, String identity) {
    // Only the no-trace case needs the repair: with a trace id the key is already per-request and
    // stamping the finding would change what the exporter writes.
    if (finding.getTraceId() != null || identity.isEmpty()) {
      return finding;
    }
    return copy(finding, identity, finding.getSpanId(), finding.getStart(), finding.getEnd());
  }

  /**
   * The same finding with the given trace/span and slice: {@link Finding} is immutable, and the two
   * places that need a derived instance (a request-identity stamp, a widened span) differ only in
   * those fields.
   */
  private static Finding copy(
      Finding source, String traceId, String spanId, int start, int end) {
    return Finding.builder()
        .ruleId(source.getRuleId())
        .kind(source.getKind())
        .severity(source.getSeverity())
        .sinkKind(source.getSinkKind())
        .source(source.getSource())
        .argument(source.getArgument())
        .slice(start, end)
        .callSite(source.getClassName(), source.getMethodName(), source.getLineNumber())
        .trace(traceId, spanId)
        .timestampMs(source.getTimestampMs())
        .description(source.getDescription())
        .build();
  }

  /** GRADED-ONLY. The merged finding may still be widened by a later slice; we replace it. */
  private void mergeOrRecord(Finding finding) {
    String trace = requestIdentityOf(finding.getTraceId());
    // One request identity for both the merge set and the store's de-duplication. Without a span
    // the trace id is null, and recording the raw finding would let the store fold this request
    // into an earlier one (see requestIdentityOf).
    Finding stamped = withRequestIdentity(finding, trace);
    if (finding.getSinkKind() == null
        || !SinkChecker.judgesWholeValue(finding.getSinkKind())) {
      store.record(stamped);
      return;
    }
    synchronized (merged) {
      if (mergedTrace == null ? trace != null : !mergedTrace.equals(trace)) {
        merged.clear();
        mergedTrace = trace;
      }
      String key =
          trace
              + '|' + finding.getRuleId()
              + '|' + finding.getSource()
              + '|' + finding.getSinkKind()
              + '|' + finding.getClassName()
              + '.' + finding.getMethodName()
              + ':' + finding.getLineNumber();
      Finding prior = merged.get(key);
      if (prior == null) {
        merged.put(key, stamped);
        store.record(stamped);
        return;
      }
      // A later slice: widen the span so the report covers the attacker-controlled union, but do
      // not record a second line. The widened model is derived from immutable Finding fields.
      int start = Math.min(prior.getStart(), finding.getStart());
      int end = Math.max(prior.getEnd(), finding.getEnd());
      if (start != prior.getStart() || end != prior.getEnd()) {
        Finding widened =
            copy(prior, prior.getTraceId(), prior.getSpanId(), start, end);
        merged.put(key, widened);
        store.replace(prior, widened);
      }
    }
  }

  FindingReporter(RuleSet rules, SinkCatalog sinks, SourceCatalog sources, FindingStore store) {
    this.rules = rules;
    this.sinks = sinks;
    this.sources = sources;
    this.store = store;
  }

  /**
   * Turn a base {@code iast-finding} event into a graded finding and record it. Called from the
   * base's listener, i.e. on the application thread that reached the sink; the body is allocation
   * and a map lookup, no IO.
   */
  void gradeBaseEvent(
      String sourceLabel,
      String sinkKind,
      String argument,
      int start,
      int end,
      String callerClass,
      String callerMethod,
      int callerLine,
      String traceId,
      String spanId) {
    SinkEntry entry = sinks.grade(sinkKind);
    String ruleId = entry == null ? sinkKind : entry.getRuleId();
    Severity severity = entry == null ? Severity.MEDIUM : entry.getSeverity();
    Finding finding =
        Finding.builder()
            .ruleId(ruleId)
            .kind(com.github.java.sec.openiast.common.RuleKind.SINK)
            .severity(severity)
            .sinkKind(sinkKind)
            .source(sourceLabel)
            .argument(argument)
            .slice(start, end)
            .callSite(callerClass, callerMethod, callerLine)
            .trace(traceId, spanId)
            .timestampMs(System.currentTimeMillis())
            .description(entry == null ? null : entry.getDescription())
            .build();
    mergeOrRecord(finding);
  }

  /** Record an already-built finding (a tool, a test or a custom hook). */
  void record(Finding finding) {
    store.record(finding);
  }

  public FindingStore store() {
    return store;
  }

  public RuleSet rules() {
    return rules;
  }

  public SinkCatalog sinks() {
    return sinks;
  }

  public SourceCatalog sources() {
    return sources;
  }

  /**
   * Read the rule pack from the file {@code rulesPath} names; an absent or unreadable file leaves
   * the built-in defaults, so the product still grades the base's sinks.
   */
  static RulePackLoader.Loaded loadRulePack(PluginContext context) {
    String rulesPath = context.getConfig("rulesPath");
    if (rulesPath == null || rulesPath.trim().isEmpty()) {
      return RulePackLoader.loadFromString("");
    }
    File file = new File(rulesPath.trim());
    if (!file.isFile()) {
      context.getLogger().warn("rulesPath " + file + " is not a readable file; using built-in rules");
      return RulePackLoader.loadFromString("");
    }
    try {
      InputStream in = new FileInputStream(file);
      RulePackLoader.Loaded loaded = RulePackLoader.load(in);
      for (String warning : loaded.getWarnings()) {
        context.getLogger().warn("rules: " + warning);
      }
      return loaded;
    } catch (Exception e) {
      context.getLogger().warn("could not read rule pack " + file + ": " + e);
      return RulePackLoader.loadFromString("");
    }
  }

  static SinkCatalog effectiveSinks(RulePackLoader.Loaded loaded) {
    return DefaultRules.sinks().merge(loaded.getSinks());
  }

  static RuleSet effectiveRules(RulePackLoader.Loaded loaded) {
    return DefaultRules.rules().merge(loaded.getRules());
  }
}
