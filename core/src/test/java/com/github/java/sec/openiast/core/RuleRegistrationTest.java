package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.github.cc11001100.weavergirl.api.interceptor.InterceptorDefinition;
import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The mapping from rules to interceptor definitions. No weaving: this checks that a rule of each
 * kind becomes the definition the base expects, and that a class-only sink rule is left to the
 * sensor path instead of weaving a whole class.
 */
class RuleRegistrationTest {

  @TempDir File tempDir;

  @Test
  void eachKindBecomesOneDefinition() throws Exception {
    File rules = writeRules(
        "sinks:\n"
            + "  - id: xss\n"
            + "    className: a.Writer\n"
            + "    methodName: write\n"
            + "    sinkKind: xss\n"
            + "    arguments: [1]\n"
            + "sources:\n"
            + "  - id: body\n"
            + "    className: a.Body\n"
            + "    methodName: read\n"
            + "    shape: RETURN\n"
            + "sanitizers:\n"
            + "  - id: escape\n"
            + "    className: a.Encoder\n"
            + "    methodName: escape\n");
    RecordingRegistry registry = new RecordingRegistry();
    OpenIastPlugin plugin = newPlugin(rules);
    plugin.registerInterceptors(registry);

    assertEquals(3, ruleDefinitions(registry), "three rules -> three definitions");
    assertEquals("open-iast-xss", nameAt(registry, "open-iast-xss"));
    assertEquals("open-iast-body", nameAt(registry, "open-iast-body"));
    assertEquals("open-iast-escape", nameAt(registry, "open-iast-escape"));
  }

  @Test
  void aClassOnlySinkRuleIsNotWovenAsAMethodInterceptor() throws Exception {
    File rules = writeRules(
        "sinks:\n"
            + "  - id: writer-class\n"
            + "    className: a.Writer\n"
            + "    sinkKind: xss\n"
            + "    sensor: true\n");
    RecordingRegistry registry = new RecordingRegistry();
    OpenIastPlugin plugin = newPlugin(rules);
    plugin.registerInterceptors(registry);
    assertEquals(0, ruleDefinitions(registry));
  }

  /** Definitions that came from a rule (not the always-on capability hooks). */
  private int ruleDefinitions(RecordingRegistry registry) {
    int count = 0;
    for (InterceptorDefinition definition : registry.definitions) {
      String name = definition.getName();
      if (!name.equals("open-iast-cross-service")
          && !name.equals("open-iast-cross-service-jakarta")
          && !name.equals("open-iast-idor-entry-javax")
          && !name.equals("open-iast-idor-entry-jakarta")) {
        count++;
      }
    }
    return count;
  }

  private String nameAt(RecordingRegistry registry, String expected) {
    for (InterceptorDefinition definition : registry.definitions) {
      if (definition.getName().equals(expected)) {
        return definition.getName();
      }
    }
    return null;
  }

  private File writeRules(String yaml) throws Exception {
    File file = new File(tempDir, "rules.yml");
    Files.write(file.toPath(), yaml.getBytes(StandardCharsets.UTF_8));
    return file;
  }

  private OpenIastPlugin newPlugin(File rulesPath) {
    OpenIastPlugin plugin = new OpenIastPlugin();
    plugin.init(new FakeContext(rulesPath.getAbsolutePath()));
    return plugin;
  }

  /** A registry that remembers what was registered. */
  static final class RecordingRegistry implements InterceptorRegistry {
    final List<InterceptorDefinition> definitions = new ArrayList<InterceptorDefinition>();

    @Override
    public void register(InterceptorDefinition definition) {
      definitions.add(definition);
    }

    @Override
    public boolean unregister(String name) {
      for (int i = 0; i < definitions.size(); i++) {
        if (definitions.get(i).getName().equals(name)) {
          definitions.remove(i);
          return true;
        }
      }
      return false;
    }

    @Override
    public List<InterceptorDefinition> getInterceptorsForClass(String className) {
      return Collections.emptyList();
    }

    @Override
    public List<InterceptorDefinition> getAllDefinitions() {
      return definitions;
    }
  }

  /** Hands the plugin a rulesPath; everything else falls back to the product's defaults. */
  static final class FakeContext implements PluginContext {
    private final Map<String, String> config = new LinkedHashMap<String, String>();

    FakeContext(String rulesPath) {
      config.put("rulesPath", rulesPath);
    }

    @Override
    public InterceptorRegistry getRegistry() {
      return new RecordingRegistry();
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
      return "open-iast";
    }
  }
}
