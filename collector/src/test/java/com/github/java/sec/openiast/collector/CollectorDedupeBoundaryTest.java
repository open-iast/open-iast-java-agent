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
 * The two ends of the collector's key: inside a request the key folds slices; across requests it
 * must not fold — when there is neither trace nor scope the key degenerates to
 * {@code |sink|source|call site} and every later request would be silently swallowed. This pins
 * the documented behaviour, so a change to the fallback path fails here first.
 */
class CollectorDedupeBoundaryTest {

  @TempDir File tempDir;

  @Test
  void twoSinksOfDifferentKindsInOneRequestBothExport() throws Exception {
    File output = new File(tempDir, "two-kinds.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new Ctx(output.getAbsolutePath()));
    Taint.openScope();
    try {
      String sqlValue = new String("1' OR '1'='1");
      Taint.tag(sqlValue, "http.parameter:q");
      Taint.sink("sql", sqlValue);
      String xssValue = new String("<script>");
      Taint.tag(xssValue, "http.parameter:name");
      Taint.sink("xss", xssValue);
    } finally {
      Taint.closeScope();
      plugin.destroy();
    }
    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(2, lines.size(), "sink kind is part of the key: a second sink is a second finding");
    assertTrue(lines.get(0).contains("\"sink\":\"sql\""));
    assertTrue(lines.get(1).contains("\"sink\":\"xss\""));
  }

  @Test
  void outsideAScopeTheTaintApiIsInertSoNoFindingIsMade() throws Exception {
    // The empty-identity branch of the key ("neither trace nor scope" -> key degenerates to
    // sink|source|call site) cannot be reached through the public taint API: TaintBridge.tag only
    // lands in a scope's store, and TaintPropagation.observeSink only reports a tainted argument
    // while a scope is open (TaintPropagation.observeSink -> observeSinkValue, which reads the
    // scope-local store). Outside a scope tag+sink therefore produce no finding at all — not a
    // folded one. This pins that boundary: if the engine ever starts reporting scopeless sinks,
    // the collector's fallback key becomes live and this test tells the next person to check the
    // fold-once-forever risk the comment in emitFrames warns about.
    File output = new File(tempDir, "no-scope.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new Ctx(output.getAbsolutePath()));
    try {
      for (int i = 0; i < 3; i++) {
        String v = new String("evil-" + i);
        Taint.tag(v, "http.parameter:q");
        Taint.sink("sql", v);
      }
    } finally {
      plugin.destroy();
    }
    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(0, lines.size(), "sinks are only observed while a scope is open");
  }

  @Test
  void aScopeIdIdenticalToTheOuterOneStillStartsANewRequest() throws Exception {
    // Nested scopes (a filter inside a servlet, a request dispatcher) share ids on purpose: the
    // stack bookkeeping returns the outer id after the inner close. The key is per request, not
    // per nesting level, so a finding emitted in the inner scope and one in the outer must still
    // both export when their (sink, source, call site) differ.
    File output = new File(tempDir, "nested.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(new Ctx(output.getAbsolutePath()));
    Taint.openScope();
    try {
      Taint.openScope();
      try {
        Taint.sink("xss", tainted("http.parameter:n", "<b>"));
      } finally {
        Taint.closeScope();
      }
      Taint.sink("sql", tainted("http.parameter:q", "2' OR 1=1"));
    } finally {
      Taint.closeScope();
      plugin.destroy();
    }
    List<String> lines = Files.readAllLines(output.toPath(), StandardCharsets.UTF_8);
    assertEquals(2, lines.size(), "a nested scope does not erase the outer request's findings");
  }

  private static String tainted(String label, String value) {
    String v = new String(value);
    Taint.tag(v, label);
    return v;
  }

  /** The file shape, no remote destination. */
  static final class Ctx implements PluginContext {
    private final Map<String, String> config = new LinkedHashMap<String, String>();

    Ctx(String findingFile) {
      config.put("findingFile", findingFile);
    }

    @Override public InterceptorRegistry getRegistry() { throw new UnsupportedOperationException(); }
    @Override public String getConfig(String key) { return config.get(key); }
    @Override public String getConfig(String key, String defaultValue) {
      String value = config.get(key);
      return value == null ? defaultValue : value;
    }
    @Override public Map<String, String> getAllConfig() { return config; }
    @Override public String getPluginName() { return "open-iast-collector"; }
  }
}
