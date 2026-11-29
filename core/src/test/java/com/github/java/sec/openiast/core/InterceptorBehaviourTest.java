package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.Finding;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RuleMatcher;
import com.github.java.sec.openiast.common.TaintPosition;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SinkEntry;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The two interceptors directly, without the agent: a source rule in both shapes, the sanitiser,
 * and the sink check. This covers the behaviour the demo only exercised for the return-value
 * shape and the xss sink.
 */
class InterceptorBehaviourTest {

  private FindingReporter reporter;
  private FindingStore store;
  private BaseFindingListener listener;

  @BeforeEach
  void open() {
    Taint.openScope();
    store = new FindingStore();
    reporter =
        new FindingReporter(
            com.github.java.sec.openiast.common.RuleSet.empty(),
            SinkCatalog.defaults(),
            com.github.java.sec.openiast.common.SourceCatalog.of(java.util.Collections
                .<com.github.java.sec.openiast.common.SourceEntry>emptyList()),
            store);
    // The interceptor reports through the base's Taint.sink; the listener grades the emit into the
    // store, the same path the plugin uses at run time.
    listener = BaseFindingListener.install(reporter);
  }

  @AfterEach
  void close() {
    if (listener != null) {
      BaseFindingListener.uninstall(listener);
      listener = null;
    }
    Taint.closeScope();
  }

  private static MethodInvocation invocation(Object... args) {
    return new MethodInvocation(InterceptorBehaviourTest.class, "call", null, args);
  }

  @Test
  void argumentShapeTagsEveryStringArgument() {
    Rule rule =
        Rule.builder()
            .id("body-arg")
            .kind(RuleKind.SOURCE)
            .matcher(RuleMatcher.builder().className("a").methodName("m").build())
            .fromArgument(true)
            .build();
    SourceInterceptor interceptor = new SourceInterceptor(rule);
    Object body = new String("attacker");
    interceptor.before(invocation(body));
    assertTrue(Taint.isTainted(body));
    assertTrue(Taint.hasSource(body, "source:body-arg"));
  }

  @Test
  void returnShapeTagsTheReturnValue() {
    Rule rule =
        Rule.builder()
            .id("body-ret")
            .kind(RuleKind.SOURCE)
            .matcher(RuleMatcher.builder().className("a").methodName("m").build())
            .fromReturnValue(true)
            .sourceLabel("http.body.json")
            .build();
    SourceInterceptor interceptor = new SourceInterceptor(rule);
    String parsed = new String("{\"q\":\"x\"}");
    MethodInvocation inv = invocation();
    inv.setReturnValue(parsed);
    interceptor.after(inv);
    assertTrue(Taint.isTainted(parsed));
    assertTrue(Taint.hasSource(parsed, "http.body.json"));
  }

  @Test
  void aPropagatorCopiesTheArgumentSourceOntoTheResult() {
    Rule rule =
        Rule.builder()
            .id("mapper")
            .kind(RuleKind.SOURCE)
            .matcher(RuleMatcher.builder().className("a").methodName("map").build())
            .fromArgument(true)
            .build();
    SourceInterceptor interceptor = new SourceInterceptor(rule);
    String input = new String("payload");
    Taint.tag(input, "http.parameter:q");
    String mapped = new String("mapped-output");
    MethodInvocation inv = invocation(input);
    inv.setReturnValue(mapped);
    interceptor.after(inv);
    assertTrue(Taint.hasSource(mapped, "http.parameter:q"), "the argument's source carries over");
  }

  @Test
  void aSanitiserClearsTheReturnValue() {
    // The base's TaintSanitizerInterceptor, which the plugin registers for a sanitiser rule.
    com.github.cc11001100.weavergirl.api.taint.TaintSanitizerInterceptor sanitiser =
        com.github.cc11001100.weavergirl.api.taint.TaintSanitizerInterceptor.returnValue();
    String input = new String("payload");
    Taint.tag(input, "http.parameter:q");
    String safe = new String("&lt;payload&gt;");
    MethodInvocation inv = invocation();
    inv.setReturnValue(safe);
    // The sanitiser clears the *return* value; the rule's real method returns the encoded string.
    sanitiser.after(inv);
    // The returned encoded string was never tagged, so it is clean by construction; the sanitiser
    // matters when a sink would otherwise see the tag carried by propagation. Assert the tag is
    // gone from a value the sanitiser was handed.
    Taint.tag(safe, "http.parameter:q");
    sanitiser.after(inv);
    assertFalse(Taint.isTainted(safe), "the sanitiser removes the mark on its return value");
  }

  @Test
  void sinkReportsOneFindingPerTaintedArgument() {
    SinkCatalog catalogue =
        SinkCatalog.defaults()
            .merge(
                SinkCatalog.of(
                    java.util.Arrays.asList(
                        SinkEntry.builder()
                            .sinkKind("xss")
                            .ruleId("xss")
                            .severity(Severity.HIGH)
                            .build())));
    SinkInterceptor interceptor =
        new SinkInterceptor(
            "xss", "xss", java.util.Collections.singletonList(TaintPosition.parameter(0)), catalogue, reporter);
    String tainted = new String("evil");
    Taint.tag(tainted, "http.parameter:q");
    interceptor.after(invocation(tainted));
    List<Finding> findings = store.list();
    assertEquals(1, findings.size());
    assertEquals("xss", findings.get(0).getSinkKind());
    assertEquals("http.parameter:q", findings.get(0).getSource());
    assertEquals(0, findings.get(0).getStart());
    assertEquals(4, findings.get(0).getEnd());

    // A clean value at the same sink is not reported.
    interceptor.after(invocation("clean"));
    assertEquals(1, store.list().size());
  }

  @Test
  void sinkWithNoArgumentIndexChecksEveryArgument() {
    SinkInterceptor interceptor =
        new SinkInterceptor(
            "cmd", "command-execution", java.util.Collections.<TaintPosition>emptyList(),
            SinkCatalog.defaults(), reporter);
    String first = "clean-arg";
    String second = new String("evil");
    Taint.tag(second, "http.parameter:cmd");
    interceptor.after(invocation(first, second));
    assertEquals(1, store.list().size());
    assertEquals("command-injection", store.list().get(0).getRuleId());
  }

  @Test
  void aPositionRuleChecksOnlyTheNamedParameterAndIgnoresOthers() {
    // positions: [P1] — only the second parameter is the sink payload.
    SinkInterceptor interceptor =
        new SinkInterceptor(
            "ssrf", "ssrf",
            java.util.Collections.singletonList(TaintPosition.parameter(1)),
            SinkCatalog.defaults(), reporter);
    String taintedFirst = new String("evil-in-p0");
    String cleanSecond = "clean";
    Taint.tag(taintedFirst, "http.parameter:url");
    interceptor.after(invocation(taintedFirst, cleanSecond));
    assertEquals(0, store.list().size(), "P0 tainted but the rule reads P1: no finding");

    String cleanFirst = "clean";
    String taintedSecond = new String("evil-in-p1");
    Taint.tag(taintedSecond, "http.parameter:host");
    interceptor.after(invocation(cleanFirst, taintedSecond));
    assertEquals(1, store.list().size(), "P1 tainted and named: one finding");
    assertEquals("ssrf", store.list().get(0).getSinkKind());
  }

  @Test
  void aPositionRuleReadsTheReceiverObject() {
    SinkInterceptor interceptor =
        new SinkInterceptor(
            "xss", "xss",
            java.util.Collections.singletonList(TaintPosition.object()),
            SinkCatalog.defaults(), reporter);
    Object taintedReceiver = new String("evil-this");
    Taint.tag(taintedReceiver, "http.parameter:q");
    MethodInvocation inv = new MethodInvocation(Object.class, "render", taintedReceiver, new Object[0]);
    interceptor.after(inv);
    assertEquals(1, store.list().size(), "the receiver carried taint");
  }
}
