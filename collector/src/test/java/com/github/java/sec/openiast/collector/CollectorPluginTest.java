package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The collector's whole path: it registers on the shared bridge, the engine emits a finding, and
 * the JSON line on disk carries the sink, source, argument, slice and a rule id/severity. This is
 * the behaviour the live demo showed but never asserted.
 */
class CollectorPluginTest {

  @TempDir File tempDir;

  @Test
  void writesOneGradedJsonLinePerFinding() throws Exception {
    File output = new File(tempDir, "findings.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new FakeContext(output.getAbsolutePath()));

    Taint.openScope();
    try {
      String value = new String("evil");
      Taint.tag(value, "http.parameter:q");
      // The base's sink asks the engine to check the value and emit; the collector's observer
      // writes the line. No agent needed.
      Taint.sink("xss", value);
    } finally {
      Taint.closeScope();
      plugin.destroy();
    }

    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(1, lines.size(), "one line for one finding");
    String line = lines.get(0);
    assertTrue(line.startsWith("{") && line.endsWith("}"), "a JSON object");
    assertTrue(line.contains("\"ruleId\":\"xss\""), line);
    assertTrue(line.contains("\"severity\":\"HIGH\""), line);
    assertTrue(line.contains("\"sink\":\"xss\""), line);
    assertTrue(line.contains("\"source\":\"http.parameter:q\""), line);
    assertTrue(line.contains("\"argument\":\"evil\""), line);
    assertTrue(line.contains("\"start\":0"), line);
    assertTrue(line.contains("\"end\":4"), line);
  }

  @Test
  void aRepeatedFindingWritesOneLineNotOnePerSliceOrPerRequest() throws Exception {
    File output = new File(tempDir, "dedupe.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new FakeContext(output.getAbsolutePath()));
    Taint.openScope();
    try {
      // Two different tainted slices of one value at one sink: one vulnerability, one line.
      String value = new String("left-mid-right");
      Taint.tag(value, "http.parameter:a");
      Taint.sink("sql", value);
      Taint.sink("sql", value);
    } finally {
      Taint.closeScope();
    }
    Taint.openScope();
    try {
      // The same request shape again (no trace id in this thread): still one finding.
      String value = new String("left-mid-right");
      Taint.tag(value, "http.parameter:a");
      Taint.sink("sql", value);
    } finally {
      Taint.closeScope();
      plugin.destroy();
    }
    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(1, lines.size(), "one distinct finding is exported once");
  }

  @Test
  void aCleanValueWritesNothing() throws Exception {
    File output = new File(tempDir, "clean.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new FakeContext(output.getAbsolutePath()));
    Taint.openScope();
    try {
      Taint.sink("xss", "not-tainted");
    } finally {
      Taint.closeScope();
      plugin.destroy();
    }
    assertTrue(!output.exists() || output.length() == 0, "a clean value emits nothing");
  }

  /** Hands the collector its config; the rest falls back to defaults. */
  static final class FakeContext implements PluginContext {
    private final Map<String, String> config = new LinkedHashMap<String, String>();

    FakeContext(String findingFile) {
      config.put("findingFile", findingFile);
    }

    @Override
    public InterceptorRegistry getRegistry() {
      throw new UnsupportedOperationException();
    }

    @Override
    public String getConfig(String key) {
      return config.get(key);
    }

    @Override
    public String getConfig(String key, String defaultValue) {
      String value = config.get(key);
      return value == null ? defaultValue : value;
    }

    @Override
    public Map<String, String> getAllConfig() {
      return config;
    }

    @Override
    public String getPluginName() {
      return "open-iast-collector";
    }
  }
}
