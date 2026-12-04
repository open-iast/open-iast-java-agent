package com.github.java.sec.openiast.collector;

import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.plugin.WeaverPlugin;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Ships the product's findings to a JSON-lines file by observing the base's taint engine.
 *
 * <p>It is a second plugin, separate from the core, because export policy is a product decision
 * that changes independently of the rules. It does not tag, check or weave anything.
 *
 * <p>It registers on {@link TaintBridge}, the object the base appends to the bootstrap loader and
 * therefore the one instance every class loader shares. That is why it sees every finding the
 * engine fires, without depending on the event publisher (which each loader can hold its own copy
 * of) or on the core plugin's classes (a separate plugin jar cannot see them).
 *
 * <p>Grading is a small table carried here, keyed by the sink label, so this jar has no dependency
 * beyond {@code weaver-girl-api}. It is a deliberate copy of the core plugin's
 * {@code SinkCatalog.defaults()}: the two jars load in different class loaders, so the collector
 * cannot read the core's catalogue. When a sink kind is added to the core catalogue it must be
 * added to {@link #DEFAULT_GRADES} too; the sink table in {@code docs/rules.md} is the shared
 * source of truth. Each line carries the sink, source, argument, slice, the application call site
 * and the trace ids.
 */
public final class CollectorPlugin implements WeaverPlugin, TaintBridge.SinkObserver {

  public static final String NAME = "open-iast-collector";

  private static final Map<String, String[]> DEFAULT_GRADES = new LinkedHashMap<String, String[]>();

  static {
    DEFAULT_GRADES.put("sql", new String[] {"sql-injection", "CRITICAL"});
    DEFAULT_GRADES.put("command-execution", new String[] {"command-injection", "CRITICAL"});
    DEFAULT_GRADES.put("xss", new String[] {"xss", "HIGH"});
    DEFAULT_GRADES.put("ssrf", new String[] {"ssrf", "HIGH"});
    DEFAULT_GRADES.put("template", new String[] {"template-injection", "HIGH"});
    DEFAULT_GRADES.put("ldap", new String[] {"ldap-injection", "HIGH"});
    DEFAULT_GRADES.put("deserialization", new String[] {"unsafe-deserialization", "CRITICAL"});
    DEFAULT_GRADES.put("path-traversal", new String[] {"path-traversal", "HIGH"});
    DEFAULT_GRADES.put("redirect", new String[] {"open-redirect", "MEDIUM"});
    DEFAULT_GRADES.put("hql", new String[] {"hql-injection", "HIGH"});
    DEFAULT_GRADES.put("xpath", new String[] {"xpath-injection", "HIGH"});
    DEFAULT_GRADES.put("xxe", new String[] {"xxe", "HIGH"});
    DEFAULT_GRADES.put("jndi", new String[] {"jndi-injection", "HIGH"});
    DEFAULT_GRADES.put("nosql", new String[] {"nosql-injection", "HIGH"});
    DEFAULT_GRADES.put("smtp", new String[] {"smtp-injection", "MEDIUM"});
    DEFAULT_GRADES.put("el", new String[] {"el-injection", "HIGH"});
    DEFAULT_GRADES.put("reflection", new String[] {"reflection-injection", "HIGH"});
    DEFAULT_GRADES.put("file-write", new String[] {"file-write", "MEDIUM"});
    DEFAULT_GRADES.put("redos", new String[] {"redos", "LOW"});
    DEFAULT_GRADES.put("idor", new String[] {"idor", "HIGH"});
  }

  private Writer writer;
  private final Object writeLock = new Object();
  private volatile boolean enabled;

  /**
   * A bounded set of {@code (trace, sink, source, call site)} keys already exported. Within one
   * request the base fires one finding per tainted slice, and the same sink can be reached on
   * every retry of a long-lived string; without a key, the same vulnerability is written once per
   * slice and once per request. The base's own store dedupes per trace only, so the exporter keeps
   * its own key to keep the JSONL at one line per distinct finding.
   */
  static final int MAX_DEDUPE_KEYS = 20000;

  private final java.util.Set<String> exportedKeys =
      java.util.Collections.newSetFromMap(new BoundedLru<String, Boolean>());

  /** An LRU map that evicts its eldest key once the export history reaches the cap. */
  private static final class BoundedLru<K, V> extends java.util.LinkedHashMap<K, V> {
    private static final long serialVersionUID = 1L;

    BoundedLru() {
      super(16, 0.75f, true);
    }

    @Override
    protected boolean removeEldestEntry(java.util.Map.Entry<K, V> eldest) {
      return size() > MAX_DEDUPE_KEYS;
    }
  }

  @Override
  public String name() {
    return NAME;
  }

  @Override
  public boolean isEnabled(PluginContext context) {
    return context.getConfigBoolean("findingExportEnabled", true);
  }

  @Override
  public void init(PluginContext context) {
    // init runs before isEnabled: read config, open the file only when the capability is on.
    this.enabled = context.getConfigBoolean("findingExportEnabled", true);
    if (!enabled) {
      return;
    }
    try {
      String path = context.getConfig("findingFile", "open-iast-findings.jsonl");
      writer =
          new BufferedWriter(
              new OutputStreamWriter(new FileOutputStream(new File(path), true), "UTF-8"));
      TaintBridge.addObserver(this);
      context.getLogger().info("exporting findings to " + path);
    } catch (Exception e) {
      writer = null;
      context.getLogger().error("could not open the finding file", e);
    }
  }

  @Override
  public void onFinding(String sourceLabel, String sinkKind, String argument, int start, int end) {
    try {
      emit(sourceLabel, sinkKind, argument, start, end);
    } catch (Throwable e) {
      System.err.println("[open-iast-collector] finding dropped: " + e);
    }
  }

  private void emit(String sourceLabel, String sinkKind, String argument, int start, int end) {
    if (!enabled || writer == null || sinkKind == null) {
      return;
    }
    String[] grade = DEFAULT_GRADES.get(sinkKind);
    String ruleId = grade == null ? sinkKind : grade[0];
    String severity = grade == null ? "MEDIUM" : grade[1];

    StackTraceElement caller = callerFrame();
    String callerClass = caller == null ? null : caller.getClassName();
    String callerMethod = caller == null ? null : caller.getMethodName();
    int line = caller == null ? -1 : caller.getLineNumber();

    String traceId = null;
    String spanId = null;
    try {
      com.github.cc11001100.weavergirl.api.tracing.SpanContext span =
          com.github.cc11001100.weavergirl.api.tracing.Tracer.getCurrentSpan();
      if (span != null) {
        traceId = span.getTraceId();
        spanId = span.getSpanId();
      }
    } catch (Throwable ignored) {
      // Trace correlation is best-effort.
    }

    // One line per distinct finding: the same (request, sink, source, call site) seen again is the
    // same vulnerability, whether it is a second slice of the same value or a later request.
    // The request identity is the trace id when there is one; a worker thread carrying a task
    // has a taint scope but no span, so the scope id stands in. Only when neither exists (no
    // trace, no scope: a static initialiser, say) does the key fall back to the sink and source
    // alone, which is the one case where a duplicate is better than a miss.
    long scopeId = scopeIdOfTheCurrentThread();
    String requestIdentity =
        traceId != null
            ? "trace:" + traceId
            : (scopeId != 0L ? "scope:" + scopeId : "");
    String key =
        requestIdentity
            + '|' + sinkKind
            + '|' + sourceLabel
            + '|' + (callerClass == null ? "" : callerClass)
            + '.' + (callerMethod == null ? "" : callerMethod)
            + ':' + line;
    boolean fresh;
    synchronized (exportedKeys) {
      fresh = exportedKeys.add(key);
    }
    if (!fresh) {
      return;
    }

    String json =
        json(ruleId, severity, sinkKind, sourceLabel, argument, start, end,
            callerClass, callerMethod, line, traceId, spanId);
    synchronized (writeLock) {
      if (writer == null) {
        return;
      }
      try {
        writer.write(json);
        writer.write('\n');
        writer.flush();
      } catch (Exception e) {
        System.err.println("[open-iast-collector] write failed: " + e);
      }
    }
  }

  /** The first non-engine, non-library frame: the application code that reached the sink. */
  private static StackTraceElement callerFrame() {
    StackTraceElement[] frames = new Throwable().getStackTrace();
    for (StackTraceElement frame : frames) {
      String className = frame.getClassName();
      if (className.startsWith("com.github.cc11001100.weavergirl.api.taint.")
          || className.startsWith("com.github.java.sec.openiast.")) {
        continue;
      }
      if (className.startsWith("java.")
          || className.startsWith("javax.")
          || className.startsWith("jdk.")
          || className.startsWith("sun.")
          || className.startsWith("com.sun.")
          || className.startsWith("net.bytebuddy.")
          || className.startsWith("org.eclipse.jetty.")
          || className.startsWith("org.h2.")
          // The base's own plugins sit between the application and the sink.
          || className.startsWith("com.github.cc11001100.weavergirl.plugins.")
          || className.startsWith("com.github.cc11001100.weavergirl.core.")) {
        continue;
      }
      return frame;
    }
    return null;
  }

  private static String json(
      String ruleId, String severity, String sink, String source, String argument,
      int start, int end, String callerClass, String callerMethod, int line,
      String traceId, String spanId) {
    StringBuilder out = new StringBuilder(256);
    out.append('{');
    field(out, "ruleId", ruleId).append(',');
    field(out, "severity", severity).append(',');
    field(out, "sink", sink).append(',');
    field(out, "source", source).append(',');
    field(out, "argument", argument).append(',');
    out.append("\"start\":").append(start).append(',');
    out.append("\"end\":").append(end).append(',');
    field(out, "className", callerClass).append(',');
    field(out, "methodName", callerMethod).append(',');
    out.append("\"line\":").append(line).append(',');
    field(out, "traceId", traceId).append(',');
    field(out, "spanId", spanId).append(',');
    out.append("\"timestamp\":").append(System.currentTimeMillis());
    out.append('}');
    return out.toString();
  }

  private static StringBuilder field(StringBuilder out, String key, String value) {
    out.append('"').append(key).append("\":");
    if (value == null) {
      out.append("null");
      return out;
    }
    out.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"':
          out.append("\\\"");
          break;
        case '\\':
          out.append("\\\\");
          break;
        case '\n':
          out.append("\\n");
          break;
        case '\r':
          out.append("\\r");
          break;
        case '\t':
          out.append("\\t");
          break;
        default:
          if (c < 0x20) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
      }
    }
    out.append('"');
    return out;
  }

  @Override
  public void registerInterceptors(InterceptorRegistry registry) {
    // Nothing to weave: the core plugin owns all hooks.
  }

  /**
   * The taint scope id of the emitting thread, or 0. Reflects, not links: the product is compiled
   * against one api jar and may run against another (the base is a separate release line), and a
   * hard link to an accessor an older api lacks would raise NoSuchMethodError at the first
   * finding, silently dropping every export. Absent means "no scope identity", never a failure.
   */
  private static long scopeIdOfTheCurrentThread() {
    try {
      Class<?> taint =
          Class.forName("com.github.cc11001100.weavergirl.api.taint.Taint", false, null);
      java.lang.reflect.Method method = taint.getMethod("currentScopeId");
      return ((Number) method.invoke(null)).longValue();
    } catch (Throwable absent) {
      return 0L;
    }
  }

  @Override
  public void destroy() {
    try {
      TaintBridge.removeObserver(this);
    } catch (Throwable ignored) {
      // The bridge is a bootstrap singleton; removal is safe even at shutdown.
    }
    synchronized (writeLock) {
      if (writer != null) {
        try {
          writer.flush();
          writer.close();
        } catch (Exception ignored) {
          // Closing a writer that is already broken.
        }
        writer = null;
      }
    }
  }
}
