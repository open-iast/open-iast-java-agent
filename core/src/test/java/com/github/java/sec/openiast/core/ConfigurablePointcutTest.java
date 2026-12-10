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
 * A rule's pointcut is <em>data</em>: a rule pack can name a superclass, an interface, an
 * annotation or several methods, and the product turns each into the base's own {@code Pointcut}
 * shape without shipping an interceptor for that framework.
 *
 * <p>This is the property that makes a new hook cheap to add: a Spring {@code HandlerAdapter} or an
 * interface-based serializer is one YAML entry, not a new class in this repository. Each test
 * weaves a real class in-process through the base's test harness, so the pointcut is proven to
 * select the method, not merely to parse.
 */
class ConfigurablePointcutTest {

  @TempDir File tempDir;

  /** The base class a {@code superClass:} rule names (a nested class is not a superclass). */
  public static class ServletBase {}

  /** The subclass a {@code superClass:} rule selects. */
  public static final class ServletLike extends ServletBase {
    String handle(String text) {
      return "handled:" + text;
    }
  }

  /** An interface a rule can name instead of a class. */
  public interface Mapper {
    String map(String text);
  }

  /** The implementation a {@code interfaceClass:} rule selects. */
  public static final class MapperImpl implements Mapper {
    @Override
    public String map(String text) {
      return "mapped:" + text;
    }
  }

  /** An annotation a rule can name instead of a class. */
  @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.RUNTIME)
  @java.lang.annotation.Target(java.lang.annotation.ElementType.TYPE)
  public @interface Handler {}

  /** A bean carrying the annotation an {@code classAnnotation:} rule selects. */
  @Handler
  public static final class AnnotatedHandler {
    String dispatch(String text) {
      return "dispatched:" + text;
    }
  }

  /** Two unrelated methods a {@code methods:} rule selects in one entry. */
  public static final class MultiMethod {
    String service(String text) {
      return "service:" + text;
    }

    String doFilter(String text) {
      return "filter:" + text;
    }

    String other(String text) {
      return "other:" + text;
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
  void aSuperClassRuleWeavesTheApplicationsSubclasses() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: super-sink\n"
                + "    superClass: " + ServletBase.class.getName() + "\n"
                + "    methodName: handle\n"
                + "    sinkKind: xss\n"
                + "    severity: HIGH\n"
                + "    positions: [P0]\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness.install(plugin).retransform(ServletLike.class);
      Taint.openScope();
      try {
        String payload = new String("<script>");
        Taint.tag(payload, "http.parameter:name");
        new ServletLike().handle(payload);
      } finally {
        Taint.closeScope();
      }
      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "superClass selects the subclass: " + findings);
      assertEquals("http.parameter:name", findings.get(0).getSource());
    } finally {
      harness.close();
    }
  }

  @Test
  void anInterfaceRuleWeavesTheImplementation() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: iface-sink\n"
                + "    interfaceClass: " + Mapper.class.getName() + "\n"
                + "    methodName: map\n"
                + "    sinkKind: template\n"
                + "    severity: HIGH\n"
                + "    positions: [P0]\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness.install(plugin).retransform(MapperImpl.class);
      Taint.openScope();
      try {
        String payload = new String("${7*7}");
        Taint.tag(payload, "http.parameter:q");
        new MapperImpl().map(payload);
      } finally {
        Taint.closeScope();
      }
      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "interfaceClass selects the implementation: " + findings);
    } finally {
      harness.close();
    }
  }

  @Test
  void anAnnotationRuleWeavesTheAnnotatedBean() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: anno-sink\n"
                + "    classAnnotation: " + Handler.class.getName() + "\n"
                + "    methodName: dispatch\n"
                + "    sinkKind: command-execution\n"
                + "    severity: CRITICAL\n"
                + "    positions: [P0]\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness.install(plugin).retransform(AnnotatedHandler.class);
      Taint.openScope();
      try {
        String payload = new String("id");
        Taint.tag(payload, "http.parameter:cmd");
        new AnnotatedHandler().dispatch(payload);
      } finally {
        Taint.closeScope();
      }
      List<Finding> findings = plugin.store().list();
      assertEquals(1, findings.size(), "classAnnotation selects the bean: " + findings);
    } finally {
      harness.close();
    }
  }

  @Test
  void severalMethodNamesAreAllWoven() throws Exception {
    File rules =
        writeRules(
            "sinks:\n"
                + "  - id: multi-sink\n"
                + "    className: " + MultiMethod.class.getName() + "\n"
                + "    methods: [service, doFilter]\n"
                + "    sinkKind: xss\n"
                + "    severity: HIGH\n"
                + "    positions: [P0]\n");
    PluginTestHarness harness = harness(rules);
    if (harness == null) {
      return;
    }
    OpenIastPlugin plugin = new OpenIastPlugin();
    // Count at the engine's sink seam, not the product store: the product store dedupes by
    // (trace, rule, source, sink, call site), and every call from one test method shares a call
    // site, so two woven methods would be indistinguishable there.
    final java.util.List<String> sinks = java.util.Collections.synchronizedList(
        new java.util.ArrayList<String>());
    com.github.cc11001100.weavergirl.api.taint.TaintBridge.SinkObserver probe =
        new com.github.cc11001100.weavergirl.api.taint.TaintBridge.SinkObserver() {
          @Override
          public void onFinding(String source, String sink, String argument, int start, int end) {
            sinks.add(sink);
          }
        };
    com.github.cc11001100.weavergirl.api.taint.TaintBridge.addObserver(probe);
    try {
      harness.install(plugin);
      harness.weave(MultiMethod.class);
      MultiMethod bean = new MultiMethod();
      for (String method : new String[] {"service", "doFilter", "other"}) {
        Taint.openScope();
        try {
          String payload = new String("<b>");
          Taint.tag(payload, "http.parameter:name");
          if ("service".equals(method)) {
            bean.service(payload);
          } else if ("doFilter".equals(method)) {
            bean.doFilter(payload);
          } else {
            bean.other(payload); // not named by the rule
          }
        } finally {
          Taint.closeScope();
        }
      }
      assertEquals(2, sinks.size(), "both named methods are woven, 'other' is not: " + sinks);
    } finally {
      com.github.cc11001100.weavergirl.api.taint.TaintBridge.removeObserver(probe);
      harness.close();
    }
  }
}
