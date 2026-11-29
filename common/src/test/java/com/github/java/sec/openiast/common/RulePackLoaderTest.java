package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The rule pack loader is the product's config surface; a typo must not silently lose a rule. */
class RulePackLoaderTest {

  @Test
  void loadsSourcesSinksSanitizersAndGrader() {
    String yaml =
        "sinks:\n"
            + "  - id: xss\n"
            + "    className: com.example.Response\n"
            + "    methodName: write\n"
            + "    sinkKind: xss\n"
            + "    severity: HIGH\n"
            + "    arguments: [1]\n"
            + "    sensor: true\n"
            + "sources:\n"
            + "  - id: json-body\n"
            + "    className: com.example.Json\n"
            + "    methodName: read\n"
            + "    shape: RETURN\n"
            + "sanitizers:\n"
            + "  - id: escape\n"
            + "    className: com.example.Encoder\n"
            + "    methodName: escapeHtml\n"
            + "grader:\n"
            + "  sql:\n"
            + "    ruleId: sql-injection\n"
            + "    severity: CRITICAL\n";
    RulePackLoader.Loaded loaded = RulePackLoader.loadFromString(yaml);

    assertTrue(loaded.getWarnings().isEmpty(), loaded.getWarnings().toString());
    assertEquals(3, loaded.getRules().size());
    Rule xss = loaded.getRules().get("xss");
    assertEquals(RuleKind.SINK, xss.getKind());
    assertTrue(xss.isSensor());
    assertEquals("xss", xss.getSinkKind());
    assertEquals(Severity.HIGH, Severity.parse(xss.getSeverity(), Severity.LOW));
    assertEquals("1", xss.getArguments()[0]);

    Rule body = loaded.getRules().get("json-body");
    assertEquals(RuleKind.SOURCE, body.getKind());
    assertTrue(body.isFromReturnValue());

    Rule sanitiser = loaded.getRules().get("escape");
    assertEquals(RuleKind.SANITIZER, sanitiser.getKind());
    assertEquals("com.example.Encoder", sanitiser.getMatcher().getClassName());

    assertEquals(Severity.CRITICAL, loaded.getSinks().get("sql").getSeverity());
    assertEquals("sql-injection", loaded.getSinks().get("sql").getRuleId());
  }

  @Test
  void aMalformedEntryIsSkippedAndReported() {
    String yaml = "sinks:\n  - methodName: write\n";
    RulePackLoader.Loaded loaded = RulePackLoader.loadFromString(yaml);
    assertEquals(1, loaded.getWarnings().size());
    assertTrue(loaded.getWarnings().get(0).contains("missing id"));
  }

  @Test
  void emptyYamlKeepsDefaults() {
    RulePackLoader.Loaded loaded = RulePackLoader.loadFromString("");
    assertEquals(0, loaded.getRules().size());
    assertEquals(Severity.HIGH, loaded.getSinks().get("sql").getSeverity());
  }
}
