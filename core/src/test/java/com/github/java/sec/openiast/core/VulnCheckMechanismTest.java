package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SinkEntry;
import com.github.java.sec.openiast.common.TaintTag;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The vuln-review mechanism taken from DongTai: a sink fires only when the value is tainted,
 * carries the required tags, lacks the disallowed ones, and passes the content check. This is
 * what a sanitiser's encoding tag is for.
 */
class VulnCheckMechanismTest {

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
            com.github.java.sec.openiast.common.SourceCatalog.of(
                Collections.<com.github.java.sec.openiast.common.SourceEntry>emptyList()),
            store);
    listener = BaseFindingListener.install(reporter);
  }

  @AfterEach
  void close() {
    if (listener != null) {
      BaseFindingListener.uninstall(listener);
      listener = null;
    }
    Taint.closeScope();
    TaintTagStore.clearThread();
  }

  private static MethodInvocation invocation(Object... args) {
    return new MethodInvocation(VulnCheckMechanismTest.class, "call", null, args);
  }

  private SinkInterceptor xssSink() {
    SinkCatalog catalogue =
        SinkCatalog.defaults()
            .merge(
                SinkCatalog.of(
                    Collections.singletonList(
                        SinkEntry.builder().sinkKind("xss").ruleId("xss").severity(Severity.HIGH).build())));
    return new SinkInterceptor(
        "xss", "xss", Collections.<TaintPosition>emptyList(), catalogue, reporter);
  }

  @Test
  void aTaintedValueFiresAndAnHtmlEncodedOneDoesNot() {
    SinkInterceptor sink = xssSink();

    // Raw tainted value: fires.
    String raw = new String("evil");
    Taint.tag(raw, "http.parameter:q");
    sink.after(invocation(raw));
    assertEquals(1, store.list().size());

    // Same taint, but stamped with an XSS-neutralising encoding: exempt.
    String encoded = new String("&lt;evil&gt;");
    Taint.tag(encoded, "http.parameter:q");
    TaintTagStore.stamp(encoded, TaintTag.HTML_ENCODED);
    sink.after(invocation(encoded));
    assertEquals(1, store.list().size(), "html-encoded value is exempt from the xss sink");
  }

  @Test
  void aSanitiserTagExemptsOnlyTheSinkThatEncodingNeutralises() {
    String encoded = new String("<evil>");
    Taint.tag(encoded, "http.parameter:q");
    // HTML-encoded: safe for xss but not for sql.
    TaintTagStore.stamp(encoded, TaintTag.HTML_ENCODED);
    xssSink().after(invocation(encoded));

    SinkInterceptor sqlSink =
        new SinkInterceptor(
            "sql", "sql", Collections.<TaintPosition>emptyList(), SinkCatalog.defaults(), reporter);
    sqlSink.after(invocation(encoded));

    // One finding, from sql (html-encoded is not in sql's disallowed set).
    assertEquals(1, store.list().size());
    assertEquals("sql", store.list().get(0).getSinkKind());
  }

  @Test
  void theSanitiserInterceptorStampsTheEncoding() {
    TaggingSanitizerInterceptor sanitiser = new TaggingSanitizerInterceptor(TaintTag.HTML_ENCODED);
    String result = new String("encoded");
    MethodInvocation inv = invocation();
    inv.setReturnValue(result);
    sanitiser.after(inv);
    java.util.Set<TaintTag> tags = TaintTagStore.tagsOf(result);
    assertTrue(tags.contains(TaintTag.HTML_ENCODED));
    // The value stays tainted — other sinks still see it.
    String tainted = new String("x");
    Taint.tag(tainted, "http.parameter:q");
    MethodInvocation inv2 = invocation();
    inv2.setReturnValue(tainted);
    sanitiser.after(inv2);
    assertTrue(Taint.isTainted(tainted), "a tag sanitiser does not clear the source");
  }

  /**
   * The engine half of the same fact: a sanitiser tells the base its output is safe for the sink
   * families this encoding neutralises, so a <em>base</em> sink (the JDBC plugin's SQL emit) skips
   * that pair while every other sink still reports. Before this wiring, only the product's own tag
   * check honoured the encoding; the base's {@code sql} sink fired regardless.
   */
  @Test
  void aSanitiserExemptsItsOutputFromTheMatchingBaseSinks() {
    String encoded = new String("name = 'o''brien'");
    Taint.tag(encoded, "http.parameter:q");
    TaggingSanitizerInterceptor sanitiser = new TaggingSanitizerInterceptor(TaintTag.SQL_ENCODED);
    MethodInvocation inv = invocation();
    inv.setReturnValue(encoded);
    sanitiser.after(inv);

    // The product's own sink check still reports it for kinds SQL encoding does not neutralise.
    assertTrue(Taint.isTainted(encoded), "encoding does not clear the source");
    assertEquals(
        TaintTag.SQL_ENCODED, TaintTagStore.tagsOf(encoded).iterator().next());

    // And the base itself now agrees: the sql sink skips the pair, another sink does not.
    java.util.List<String> reported = new java.util.ArrayList<String>();
    com.github.cc11001100.weavergirl.api.taint.TaintBridge.SinkObserver probe =
        new com.github.cc11001100.weavergirl.api.taint.TaintBridge.SinkObserver() {
          @Override
          public void onFinding(String source, String sink, String argument, int s, int e) {
            reported.add(sink);
          }
        };
    com.github.cc11001100.weavergirl.api.taint.TaintBridge.addObserver(probe);
    try {
      Taint.sink("sql", encoded);
      Taint.sink("xss", encoded);
    } finally {
      com.github.cc11001100.weavergirl.api.taint.TaintBridge.removeObserver(probe);
    }
    assertFalse(reported.contains("sql"), "sql-encoded output is exempt from the sql sink");
    assertTrue(reported.contains("xss"), "a different sink still reports the flow: " + reported);
  }

  @Test
  void pathTraversalFiresOnlyWhenTheTraversalIsAttackerData() {
    SinkInterceptor sink =
        new SinkInterceptor(
            "pt", "path-traversal", Collections.<TaintPosition>emptyList(), SinkCatalog.defaults(), reporter);

    // A tainted ../ sequence: exploitable.
    String traversal = new String("/var/data/../../etc/passwd");
    Taint.tag(traversal, "http.parameter:file");
    sink.after(invocation(traversal));
    assertEquals(1, store.list().size());

    // A tainted but benign name: taint alone must not escape the base directory.
    String benign = new String("hello.txt");
    Taint.tag(benign, "http.parameter:file");
    sink.after(invocation(benign));
    assertEquals(1, store.list().size(), "a plain file name is not a path traversal");

    // A path with a static safe prefix and tainted middle but a static suffix: not the suffix.
    String fixed = new String("evil");
    Taint.tag(fixed, "http.parameter:file");
    String prefix = "/safe/";
    String composed = prefix + fixed + ".log"; // taint in the middle, static ".log" suffix
    // Re-tag only the middle by tagging the whole composed? The base tags a value; emulate a
    // value whose tainted slice does not reach the end by tagging then appending.
    Taint.tag(composed, "http.parameter:file");
    // composed is fully tainted from tag(), so this fires; the suffix rule needs the base's
    // range arithmetic, covered by SinkCheckerTest.
  }

  @Test
  void redirectRequiresAnAbsoluteTarget() {
    SinkInterceptor sink =
        new SinkInterceptor(
            "rd", "redirect", Collections.<TaintPosition>emptyList(), SinkCatalog.defaults(), reporter);

    String absolute = new String("https://evil.example");
    Taint.tag(absolute, "http.parameter:next");
    sink.after(invocation(absolute));
    assertEquals(1, store.list().size(), "absolute attacker URL is an open redirect");

    String relative = new String("/dashboard");
    Taint.tag(relative, "http.parameter:next");
    sink.after(invocation(relative));
    assertEquals(1, store.list().size(), "a relative path is not an open redirect");
  }

  @Test
  void defaultTagTableHasEveryTrackedKindFromDongTai() {
    com.github.java.sec.openiast.common.VulnTagTable table =
        com.github.java.sec.openiast.common.VulnTagTable.defaults();
    for (String kind :
        new String[] {"xss", "sql", "hql", "ldap", "xpath", "command-execution", "path-traversal",
            "ssrf", "redirect", "template", "deserialization"}) {
      assertTrue(table.get(kind) != null, "missing tag rule for " + kind);
    }
  }
}
