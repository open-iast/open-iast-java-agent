package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Matcher semantics (literal vs regex) and the store's dedupe are the two easy things to get wrong. */
class RuleMatcherAndStoreTest {

  @Test
  void literalWinsAndPatternIsFullMatch() {
    RuleMatcher byName = RuleMatcher.builder().className("a.B").methodName("m").build();
    assertTrue(byName.matchesClass("a.B"));
    assertFalse(byName.matchesClass("a.BC"));
    assertTrue(byName.matchesMethod("m"));
    assertFalse(byName.matchesMethod("x"));

    RuleMatcher byPattern = RuleMatcher.builder().classPattern("a\\.\\w+").build();
    assertTrue(byPattern.matchesClass("a.B"));
    assertFalse(byPattern.matchesClass("x.B"));
  }

  @Test
  void classShapesExtendInterfaceAndAnnotationMatchLoadedClasses() {
    RuleMatcher bySuper = RuleMatcher.builder().superClass("java.util.ArrayList").build();
    assertTrue(bySuper.hasClass());
    assertTrue(bySuper.matchesLoadedClass(Holder.class));
    assertFalse(bySuper.matchesLoadedClass(java.util.ArrayList.class));

    RuleMatcher byInterface = RuleMatcher.builder().interfaceClass("java.lang.Runnable").build();
    assertTrue(byInterface.matchesLoadedClass(Runner.class));
    assertFalse(byInterface.matchesLoadedClass(Holder.class));

    RuleMatcher byAnnotation = RuleMatcher.builder().classAnnotation("java.lang.Deprecated").build();
    assertTrue(byAnnotation.matchesLoadedClass(Holder.class));
    assertFalse(byAnnotation.matchesLoadedClass(Runner.class));

    // A name-only caller cannot decide the reflective shapes; it gets true so the loaded class
    // (the woven pointcut) makes the decision rather than a stale name filter.
    assertTrue(bySuper.matchesClass("whatever.Name"));
  }

  @Test
  void severalMethodNamesAreAnExactOr() {
    RuleMatcher many = RuleMatcher.builder().className("a.B")
        .methods(java.util.Arrays.asList("service", "doFilter", " ")).build();
    assertTrue(many.hasMethod());
    assertTrue(many.matchesMethod("service"));
    assertTrue(many.matchesMethod("doFilter"));
    assertFalse(many.matchesMethod("doGet"));
    assertFalse(many.matchesMethod(""));
    assertEquals(2, many.getMethods().length);
    assertEquals("service", many.getMethods()[0]);
    assertEquals("doFilter", many.getMethods()[1]);
  }

  @Test
  void storeDeduplicatesWithinOneTrace() {
    FindingStore store = new FindingStore();
    Finding first = finding("trace-1", "q");
    Finding duplicate = finding("trace-1", "q");
    Finding otherTrace = finding("trace-2", "q");
    assertTrue(store.record(first));
    assertFalse(store.record(duplicate));
    assertTrue(store.record(otherTrace));
    assertEquals(2, store.size());
    assertEquals(1, store.duplicates());
  }

  @Test
  void findingJsonEscapesQuotes() {
    Finding finding =
        Finding.builder()
            .ruleId("r1")
            .kind(RuleKind.SINK)
            .severity(Severity.HIGH)
            .sinkKind("xss")
            .source("http.parameter:q")
            .argument("a\"b")
            .slice(0, 3)
            .build();
    String json = finding.toJson();
    assertTrue(json.contains("\"argument\":\"a\\\"b\""));
    assertTrue(json.contains("\"severity\":\"HIGH\""));
  }

  /** Extends ArrayList (a superclass shape target) and is annotated @Deprecated. */
  @Deprecated
  static class Holder extends java.util.ArrayList<String> {
    private static final long serialVersionUID = 1L;
  }

  static class Runner implements Runnable {
    @Override
    public void run() {}
  }

  private static Finding finding(String trace, String source) {
    return Finding.builder()
        .ruleId("r1")
        .kind(RuleKind.SINK)
        .sinkKind("xss")
        .source(source)
        .argument("payload")
        .callSite("a.B", "m", 3)
        .trace(trace, "s")
        .build();
  }
}
