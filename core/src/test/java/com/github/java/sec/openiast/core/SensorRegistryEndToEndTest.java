package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
 * End to end through the base's <em>sensor registry</em> (the supported path this product now uses
 * instead of a hand-written transformer):
 *
 * <ul>
 *   <li>a {@code sensor: true} sink is checked inside its own body, before it runs;
 *   <li>a {@code callSite: true} sink is checked in the caller, so a JDK or library callee the
 *       product cannot weave still reports;
 *   <li>a {@code block: true} sink refuses the call after reporting it (RASP).
 * </ul>
 *
 * <p>The harness attaches the instrumentation agent in-process and weaves only the classes the
 * test names, so this proves the real woven call, not a simulation of one.
 */
class SensorRegistryEndToEndTest {

  @TempDir File tempDir;

  /** The sink whose own body is dangerous. */
  public static final class Writer {
    static String written;

    public void write(String text) {
      written = text;
    }
  }

  /** A callee the product does not own; the call-site rule names it. */
  public static final class JdkLike {
    public static String command(String text) {
      return "ran:" + text;
    }
  }

  /** The application code that calls the callee; the call-site check is woven here. */
  public static final class Caller {
    String run(String payload) {
      return JdkLike.command(payload);
    }
  }

  private File writeRules(String body) throws Exception {
    File rules = new File(tempDir, "rules.yml");
    Files.write(rules.toPath(), body.getBytes(StandardCharsets.UTF_8));
    return rules;
  }

  private static PluginTestHarness harness(File rules) {
    try {
      return PluginTestHarness.create().config("open-iast", "rulesPath", rules.getAbsolutePath());
    } catch (IllegalStateException cannotAttach) {
      assumeTrue(false, "JVM forbids self-attachment: " + cannotAttach.getMessage());
      return null;
    }
  }

  @Test
  void aSensorRuleIsCheckedInsideItsOwnBodyBeforeItRuns() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: xss-body\n"
                + "    className: " + Writer.class.getName().replace('$', '$') + "\n"
                + "    methodName: write\n"
                + "    sinkKind: xss\n"
                + "    severity: HIGH\n"
                + "    positions: [P0]\n"
                + "    sensor: true\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness.install(plugin).retransform(Writer.class);
      Taint.openScope();
      try {
        String payload = new String("<script>");
        Taint.tag(payload, "http.parameter:name");
        new Writer().write(payload);
      } finally {
        Taint.closeScope();
      }
      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "the sensor reports the tainted argument: " + findings);
      assertEquals("http.parameter:name", findings.get(0).getSource());
      assertTrue(SensorSchedules.hasSensorFor(plugin, Writer.class.getName()),
          "the plugin declared the sensor through the base's registry");
    } finally {
      harness.close();
    }
  }

  @Test
  void aCallSiteRuleIsCheckedInTheCallerOfACalleeWeCannotWeave() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: command-call\n"
                + "    className: " + JdkLike.class.getName() + "\n"
                + "    methodName: command\n"
                + "    sinkKind: command-execution\n"
                + "    severity: CRITICAL\n"
                + "    positions: [P0]\n"
                + "    callSite: true\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      // The callee is deliberately NOT woven: only the caller is.
      harness.install(plugin).retransform(Caller.class);
      Taint.openScope();
      try {
        String payload = new String("id; rm -rf /");
        Taint.tag(payload, "http.parameter:cmd");
        new Caller().run(payload);
      } finally {
        Taint.closeScope();
      }
      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "the call-site check reports the argument: " + findings);
      assertEquals("command-execution", findings.get(0).getSinkKind());
      assertEquals("http.parameter:cmd", findings.get(0).getSource());
    } finally {
      harness.close();
    }
  }

  @Test
  void aBlockRuleRefusesTheCallAfterReportingIt() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: block-command\n"
                + "    className: " + JdkLike.class.getName() + "\n"
                + "    methodName: command\n"
                + "    sinkKind: command-execution\n"
                + "    severity: CRITICAL\n"
                + "    positions: [P0]\n"
                + "    callSite: true\n"
                + "    block: true\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness.install(plugin).retransform(Caller.class);
      Taint.setBlockThrows(false);
      Taint.openScope();
      String refused;
      try {
        String payload = new String("id");
        Taint.tag(payload, "http.parameter:cmd");
        refused = new Caller().run(payload);
      } finally {
        Taint.closeScope();
      }
      // RASP: the callee did not run, so its prefix is absent from the answer.
      assertEquals(null, refused, "a refused call answers null for a String return");
      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "a blocked call is still reported: " + findings);
      Taint.setBlockThrows(false);
    } finally {
      harness.close();
    }
  }

  /** Small helper that reads the plugin's declared sensors without touching private state. */
  static final class SensorSchedules {
    static boolean hasSensorFor(OpenIastPlugin plugin, String className) {
      for (com.github.cc11001100.weavergirl.api.probe.SinkSensor sensor : plugin.sinkSensors()) {
        if (sensor.wants(className)) {
          return true;
        }
      }
      return false;
    }
  }
}
