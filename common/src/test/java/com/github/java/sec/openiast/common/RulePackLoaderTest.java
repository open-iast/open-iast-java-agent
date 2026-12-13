package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
            + "  - id: exec-call\n"
            + "    className: java.lang.Runtime\n"
            + "    methodName: exec\n"
            + "    sinkKind: command-execution\n"
            + "    positions: [P0]\n"
            + "    callSite: true\n"
            + "    block: true\n"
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
    assertEquals(4, loaded.getRules().size());
    Rule xss = loaded.getRules().get("xss");
    assertEquals(RuleKind.SINK, xss.getKind());
    assertTrue(xss.isSensor());
    assertFalse(xss.isCallSite());
    assertFalse(xss.isBlock());
    assertEquals("xss", xss.getSinkKind());

    Rule exec = loaded.getRules().get("exec-call");
    assertTrue(exec.isCallSite(), "a callSite: true sink is a call-site check");
    assertTrue(exec.isBlock(), "a block: true sink refuses the call on a hit");
    assertFalse(exec.isSensor());
    assertEquals(0, exec.getPositions().get(0).getParameterIndex());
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

  @Test
  void aRuleIdReusedInTwoSectionsIsReported() {
    // The same id under propagators and sanitizers collapses in the by-id map (the later section
    // wins), which silently turns a [P0]->[R] propagator into a sanitizer that clears the mark.
    String yaml =
        "propagators:\n"
            + "  - id: branch\n"
            + "    className: com.example.Carrier\n"
            + "    methodName: branch\n"
            + "    positions: [P0]\n"
            + "    targets: [R]\n"
            + "sanitizers:\n"
            + "  - id: branch\n"
            + "    className: com.example.Carrier\n"
            + "    methodName: branch\n";
    RulePackLoader.Loaded loaded = RulePackLoader.loadFromString(yaml);
    String joined = String.join(" | ", loaded.getWarnings());
    assertTrue(joined.contains("duplicate rule id 'branch'"), joined);
  }
}
