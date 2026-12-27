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
  void aRepeatedFindingWritesOneLineNotOnePerSlice() throws Exception {
    File output = new File(tempDir, "dedupe.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new FakeContext(output.getAbsolutePath()));
    Taint.openScope();
    try {
      // Two different tainted slices of one value at one sink in one request: one vulnerability,
      // one line, whether the request is anchored by a trace id or by its taint scope.
      String value = new String("left-mid-right");
      Taint.tag(value, "http.parameter:a");
      Taint.sink("sql", value);
      Taint.sink("sql", value);
    } finally {
      Taint.closeScope();
      plugin.destroy();
    }
    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(1, lines.size(), "one distinct finding is exported once per request");
  }

  @Test
  void aFindingInANewRequestIsWrittenAgainWithoutATraceId() throws Exception {
    // Per-request de-duplication without a trace id needs the scope identity the api exposes.
    // Against an api that predates it the collector still runs (it reflects), but two requests
    // with the same sink and source collapse into one line: that is the documented degradation,
    // so this test only asserts the behaviour it can actually hold.
    org.junit.jupiter.api.Assumptions.assumeTrue(
        hasScopeIdAccessor(), "api does not expose the taint scope id");
    File output = new File(tempDir, "two-requests.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new FakeContext(output.getAbsolutePath()));
    for (int request = 0; request < 2; request++) {
      // Each request is its own taint scope: a worker thread that emits a finding has no span,
      // so the scope is the only request identity there is. Both must be exported.
      Taint.openScope();
      try {
        String value = new String("left-mid-right");
        Taint.tag(value, "http.parameter:a");
        Taint.sink("sql", value);
      } finally {
        Taint.closeScope();
      }
    }
    plugin.destroy();
    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(2, lines.size(), "one export per request, not one per process");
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

  /**
   * One finding used to pay two full-stack {@code Throwable} traces (the named caller and the
   * rendered stack). They now come from one bounded capture, so a 400-frame request pays a flat
   * window instead of every frame twice.
   */
  @Test
  void theFramesAnEmitReadsAreOneBoundedCapture() {
    StackTraceElement[] frames = captureAtDepth(400);
    assertTrue(
        frames.length <= CollectorPlugin.FINDING_CAPTURE_BUDGET,
        "the export read " + frames.length + " frames; one finding must not read the whole stack");
  }

  private static StackTraceElement[] captureAtDepth(int remaining) {
    if (remaining == 0) {
      return CollectorPlugin.findingFrames();
    }
    return captureAtDepth(remaining - 1);
  }

  private static boolean hasScopeIdAccessor() {
    try {
      // Use the context loader that loaded Taint in this JVM: the min_supported_api gate means an
      // older api may be what the build resolved, and `false, null` (bootstrap loader) would then
      // report "missing" for a method the loaded class actually has.
      Class.forName("com.github.cc11001100.weavergirl.api.taint.Taint", false,
              CollectorPluginTest.class.getClassLoader())
          .getMethod("currentScopeId");
      return true;
    } catch (Throwable absent) {
      return false;
    }
  }

  /** Hands the collector its config; the rest falls back to defaults. */
  static final class FakeContext implements PluginContext {
    private final Map<String, String> config = new LinkedHashMap<String, String>();

    FakeContext(String findingFile) {
      config.put("findingFile", findingFile);
    }

    /** The remote shape: no file, an ingest URL and its key. */
    FakeContext(String findingFile, String findingUrl, String findingToken) {
      if (findingFile != null) {
        config.put("findingFile", findingFile);
      }
      config.put("findingUrl", findingUrl);
      config.put("findingToken", findingToken);
    }

    FakeContext put(String key, String value) {
      config.put(key, value);
      return this;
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
