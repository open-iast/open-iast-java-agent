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
    store.record(finding);
    com.github.java.sec.openiast.api.OpenIAST.publishRecordedCount(store.recorded());
  }

  /** Record an already-built finding (a tool, a test or a custom hook). */
  void record(Finding finding) {
    store.record(finding);
    com.github.java.sec.openiast.api.OpenIAST.publishRecordedCount(store.recorded());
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
