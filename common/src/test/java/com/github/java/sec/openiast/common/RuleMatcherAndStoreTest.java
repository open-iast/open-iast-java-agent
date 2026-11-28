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
