package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The shipped default rule pack ({@code config/default-rules.yml}) is what a real Spring MVC
 * application gets when it does not write its own rules. It must load cleanly, and every sink it
 * declares must name the class and the method that make the rule usable.
 *
 * <p>Two shapes are asserted here, because they are easy to get wrong in a pack that looks fine:
 *
 * <ul>
 *   <li><b>Plain sink rules, not sensors or call-site rules.</b> The pack's xss/ssrf checks have to
 *       run the product's value-level {@link SinkChecker}; the base's sensor and call-site
 *       emitters bypass it, so a {@code sensor: true} default pack would report every encoded
 *       response and every whitelisted URL no matter how safe the route is. The smoke run against
 *       the Spring fixture proves the interceptor path works on a framework class.
 *   <li><b>Every sink family it declares has a value-level check the pack can rely on.</b> The tag
 *       table and {@code SinkChecker} are what make the pack silent on the safe routes; a family
 *       with no check (path-traversal, redirect) would need a custom pack.
 * </ul>
 *
 * <p>The file lives at the repository root, not inside this module; the path is resolved from any
 * surefire working directory by walking up to the checkout root, so the test cannot pass by
 * accidentally finding a stale copy.
 */
class DefaultRulePackTest {

  private static File repoFile(String relative) {
    File dir = new File("").getAbsoluteFile();
    while (dir != null) {
      File candidate = new File(dir, relative);
      if (candidate.isFile()) {
        return candidate;
      }
      dir = dir.getParentFile();
    }
    throw new AssertionError(relative + " does not exist in this checkout's ancestors");
  }

  private static RulePackLoader.Loaded loadDefault() {
    File rules = repoFile("config/default-rules.yml");
    try (InputStream in = new FileInputStream(rules)) {
      return RulePackLoader.load(in);
    } catch (java.io.IOException e) {
      throw new AssertionError("config/default-rules.yml could not be read: " + e, e);
    }
  }

  @Test
  void theDefaultPackLoadsWithNoSkippedEntries() {
    RulePackLoader.Loaded loaded = loadDefault();
    assertEquals(
        java.util.Collections.emptyList(),
        loaded.getWarnings(),
        "a shipped pack must not contain malformed entries: " + loaded.getWarnings());
    assertTrue(loaded.getRules().size() >= 2, "expected at least two rules: " + loaded.getRules());
  }

  /**
   * Every sink rule names a literal class and method, a sink kind, a severity, and at least one
   * position — the fields the plugin's rule→interceptor mapping reads. Nothing in this pack opts
   * into the sensor or call-site halves: see the class comment for why.
   */
  @Test
  void everyDefaultSinkRuleIsFullyDescribedAndUsesTheValueCheckingForm() {
    RulePackLoader.Loaded loaded = loadDefault();
    int sinks = 0;
    for (Rule rule : loaded.getRules().all()) {
      if (rule.getKind() != RuleKind.SINK) {
        continue;
      }
      assertNotNull(rule.getId(), "rule without id: " + rule);
      assertNotNull(rule.getSinkKind(), "rule " + rule.getId() + " has no sinkKind");
      assertNotNull(rule.getSeverity(), "rule " + rule.getId() + " has no severity");
      assertFalse(rule.getPositions().isEmpty(), "rule " + rule.getId() + " names no position");
      assertNotNull(rule.getMatcher().getClassName(),
          "rule " + rule.getId() + " has no literal className");
      assertNotNull(rule.getMatcher().getMethodName(),
          "rule " + rule.getId() + " has no literal methodName");
      // The whole point of the plain form: the product's SinkChecker has to run.
      assertFalse(rule.isSensor(),
          "rule " + rule.getId() + " is a sensor rule; the base's emit path bypasses SinkChecker,"
              + " so the pack would report encoded responses and whitelisted URLs");
      assertFalse(rule.isCallSite(),
          "rule " + rule.getId() + " is a call-site rule; its emit bypasses SinkChecker for the"
              + " same reason a sensor rule does");
      sinks++;
    }
    assertTrue(sinks >= 2, "expected at least two sink rules: " + sinks);
  }

  /** Every sanitiser has a tag: a plain untaint would silence sinks it does not neutralise. */
  @Test
  void everyDefaultSanitiserProvesAnEncodingTag() {
    RulePackLoader.Loaded loaded = loadDefault();
    int sanitizers = 0;
    for (Rule rule : loaded.getRules().all()) {
      if (rule.getKind() != RuleKind.SANITIZER) {
        continue;
      }
      assertNotNull(rule.getMatcher().getClassName(),
          "sanitiser " + rule.getId() + " has no className");
      assertNotNull(rule.getMatcher().getMethodName(),
          "sanitiser " + rule.getId() + " has no methodName");
      assertNotNull(rule.getTag(),
          "sanitiser " + rule.getId() + " has no tag; a plain untaint would silence sinks whose"
              + " metacharacters the encoding does not neutralise");
      sanitizers++;
    }
    assertTrue(sanitizers >= 1,
        "the default pack must ship the html-encoding sanitiser that silences its xss route");
  }

  /**
   * The families shipped and the ones deliberately left out, with the reason written down where a
   * future editor will read it. Both shipped families have a value-level check the pack relies on:
   * xss's markup check plus the html-encoded sanitiser tag, ssrf's host-under-taint check.
   */
  @Test
  void theDefaultPackCoversTheCheckedFamilyAndOmitsTheUncheckedOnes() {
    RulePackLoader.Loaded loaded = loadDefault();
    List<String> kinds = new java.util.ArrayList<String>();
    for (Rule rule : loaded.getRules().all()) {
      if (rule.getKind() == RuleKind.SINK) {
        kinds.add(rule.getSinkKind());
      }
    }
    assertTrue(kinds.contains("xss"),
        "default pack does not cover xss: " + kinds);
    assertTrue(kinds.contains("ssrf"),
        "default pack does not cover ssrf: " + kinds);
    assertFalse(kinds.contains("path-traversal"),
        "path-traversal must stay out: a rule for a JDK path constructor would fire on benign"
            + " names like hello.txt, and the traversal check needs the application's real file"
            + " entry point named in a custom pack. kinds: " + kinds);
    assertFalse(kinds.contains("redirect"),
        "redirect must stay out: any tainted redirect target reports unless the application"
            + " validates it, and the exceptions belong in a custom pack. kinds: " + kinds);
    assertFalse(kinds.contains("template"),
        "template must stay out: it is an output-encoding propagation family; a rule for a"
            + " template render call fires on every request string. kinds: " + kinds);
  }
}
