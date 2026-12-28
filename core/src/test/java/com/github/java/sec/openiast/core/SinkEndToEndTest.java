package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.testkit.PluginTestHarness;
import com.github.java.sec.openiast.common.Finding;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end through the real engine: a product sink rule, a tainted value, and the finding the
 * product grades. Uses the base's in-process test harness, which attaches the instrumentation
 * agent and weaves only the classes this test names.
 *
 * <p>It does not need {@code taint=true}: a value is tagged explicitly with {@code Taint.tag},
 * which is what a source rule does after the base's servlet plugin opens the scope. The harness
 * proves the rule→interceptor→engine→observer→finding path without the JDK string advice.
 */
class SinkEndToEndTest {

  @TempDir File tempDir;

  /** A class the test weaves; its method is the sink the rule names. */
  static final class Writer {
    static String last;

    String write(String text) {
      last = text;
      return "wrote:" + text;
    }
  }

  @Test
  void aTaintedValueAtASinkRuleIsReported() throws Exception {
    File rules = new File(tempDir, "rules.yml");
    Files.write(
        rules.toPath(),
        ("sinks:\n"
                + "  - id: xss\n"
                + "    className: com.github.java.sec.openiast.core.SinkEndToEndTest$Writer\n"
                + "    methodName: write\n"
                + "    sinkKind: xss\n"
                + "    severity: HIGH\n"
                + "    arguments: [0]\n")
            .getBytes(StandardCharsets.UTF_8));

    PluginTestHarness harness;
    try {
      harness = PluginTestHarness.create();
    } catch (IllegalStateException cannotAttach) {
      assumeTrue(false, "JVM forbids self-attachment: " + cannotAttach.getMessage());
      return;
    }

    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness
          .config("open-iast", "rulesPath", rules.getAbsolutePath())
          .install(plugin)
          // weave() asserts the class really carries woven bytes. That assertion works on the self
          // engine too since the base records its own woven classes (the base's R6 fix), so the
          // test proves the check is in the bytecode rather than merely visited.
          .weave(Writer.class);

      Taint.openScope();
      try {
        String tainted = new String("payload");
        Taint.tag(tainted, "http.parameter:q");
        new Writer().write(tainted);
      } finally {
        Taint.closeScope();
      }

      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "one finding for one tainted value at the sink");
      Finding finding = findings.get(0);
      assertEquals("xss", finding.getRuleId());
      assertEquals("xss", finding.getSinkKind());
      assertEquals("http.parameter:q", finding.getSource());
      assertEquals("payload", finding.getArgument());

      // The finding names the application method that reached the sink, with its real source line.
      // Before call-site tracking landed this method reported the sink's own class with line -1:
      // the interceptor and the grading listener each walked the stack, and the first one landed on
      // the woven method's entry frame (no line number) because the sink is reached through it.
      assertEquals(
          SinkEndToEndTest.class.getName(),
          finding.getClassName(),
          "the caller class, not the sink class the woven frame names");
      assertTrue(finding.getLineNumber() >= 0, "the caller's line, not the -1 placeholder");

      // A clean value at the same sink is not a finding.
      new Writer().write("clean");
      assertEquals(1, plugin.store().list().size(), "a clean value adds nothing");
      assertTrue(plugin.store().recorded() >= 1);
    } finally {
      harness.close();
    }
  }
}
