package com.github.java.sec.openiast.api;

import com.github.java.sec.openiast.common.RuleSet;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;

/**
 * The product's facade for code that is not the core plugin.
 *
 * <p>The core plugin is not the only place a hook can live: an application's own
 * {@code WeaverPlugin} may want to tag a value it knows is attacker data (a request body its
 * framework decoded before the agent saw it), or ask the product whether a template it is about to
 * render carries taint. Rather than depend on the core plugin's internals, such a plugin calls
 * here.
 *
 * <p>Every method is a thin wrapper over the base's {@code Taint} API. The base is what publishes
 * the finding: {@link #sink} calls {@code Taint.sink}, which asks the base's engine to check the
 * values and emit an {@code iast-finding} event; the core plugin's listener grades that event into
 * the product's {@code Finding}. So a caller gets the product's severity and rule id without this
 * class knowing anything about export.
 *
 * <p>Safe to call when the product is not installed: source tagging falls through to the base,
 * and a sink check still returns the base's answer.
 */
public final class OpenIAST {

  private static volatile boolean active;
  private static volatile RuleSet rules = RuleSet.empty();
  private static volatile SinkCatalog sinks = SinkCatalog.defaults();

  private OpenIAST() {}

  /** Whether the core plugin is loaded and enabled in this process. */
  public static boolean isActive() {
    return active;
  }

  /** The rules the core plugin loaded, for a hook that wants to read one. */
  public static RuleSet rules() {
    return rules;
  }

  /** The sink catalogue the core plugin loaded. */
  public static SinkCatalog sinks() {
    return sinks;
  }

  /**
   * Tag {@code value} as attacker data. The label convention is {@code source:<rule id>}, so a
   * finding the base reports is attributed to the rule named here.
   *
   * @param value the value to tag
   * @param ruleId the source rule id
   */
  public static void tag(Object value, String ruleId) {
    if (value == null) {
      return;
    }
    String label = ruleId == null || ruleId.isEmpty() ? "open-iast" : label(ruleId);
    com.github.cc11001100.weavergirl.api.taint.Taint.tag(value, label);
  }

  /**
   * Check whether any of {@code values} is tainted and, if so, report a finding for
   * {@code sinkKind}. This is the base's {@code Taint.sink}: the base emits one finding per
   * tainted slice with the source, the sink label and the application call site, and the core
   * plugin's listener grades it with the rule id and severity from the catalogue.
   *
   * @param sinkKind the sink label; a catalogue entry for it supplies rule id and severity
   * @param values the values reaching the sink
   * @return true when at least one value was tainted
   */
  public static boolean sink(String sinkKind, Object... values) {
    return com.github.cc11001100.weavergirl.api.taint.Taint.sink(sinkKind, values);
  }

  /**
   * Clear the marks on {@code value} because the caller proved it safe (a whitelist, an encoder).
   *
   * @param value the value to clean
   * @return true when at least one mark was removed
   */
  public static boolean untaint(Object value) {
    return com.github.cc11001100.weavergirl.api.taint.Taint.untaint(value);
  }

  /** Whether {@code value} carries any mark. */
  public static boolean isTainted(Object value) {
    return com.github.cc11001100.weavergirl.api.taint.Taint.isTainted(value);
  }

  /** Whether {@code value} carries the mark written by {@link #tag(Object, String)}. */
  public static boolean isTaintedFrom(Object value, String ruleId) {
    if (value == null || ruleId == null) {
      return false;
    }
    return com.github.cc11001100.weavergirl.api.taint.Taint.hasSource(value, label(ruleId));
  }

  /** Severity declared for a sink kind, or {@link Severity#MEDIUM} when none is configured. */
  public static Severity severityOf(String sinkKind) {
    com.github.java.sec.openiast.common.SinkEntry entry = sinks.get(sinkKind);
    return entry == null ? Severity.MEDIUM : entry.getSeverity();
  }

  /**
   * The taint summary header to forward on an outbound call to another service, or {@code null}
   * when this request carries no taint. An HTTP client hook or gateway calls this and adds it to
   * the outgoing request headers so the flow stays visible across the service boundary.
   *
   * @return a header name/value pair to send, or null
   */
  public static java.util.Map.Entry<String, String> outboundHeader() {
    CrossServiceBridge bridge = crossService;
    if (bridge == null) {
      return null;
    }
    String value = bridge.outboundHeader();
    if (value == null) {
      return null;
    }
    return new java.util.AbstractMap.SimpleImmutableEntry<String, String>(
        com.github.java.sec.openiast.common.InterServiceTaint.HEADER, value);
  }

  // --- wiring by the core plugin; not part of the public contract ---

  /** The cross-service half, implemented by the core plugin (it holds the per-request state). */
  public interface CrossServiceBridge {
    /** The value to send in {@link com.github.java.sec.openiast.common.InterServiceTaint#HEADER}. */
    String outboundHeader();
  }

  private static volatile CrossServiceBridge crossService;

  public static void installCrossService(CrossServiceBridge bridge) {
    crossService = bridge;
  }

  public static void activate() {
    active = true;
  }

  public static void deactivate() {
    active = false;
    crossService = null;
  }

  public static void installRules(RuleSet ruleSet, SinkCatalog catalog) {
    rules = ruleSet == null ? RuleSet.empty() : ruleSet;
    sinks = catalog == null ? SinkCatalog.defaults() : catalog;
  }

  static String label(String ruleId) {
    return "source:" + ruleId;
  }
}
