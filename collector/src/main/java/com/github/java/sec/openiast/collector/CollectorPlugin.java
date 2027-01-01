package com.github.java.sec.openiast.collector;

import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.plugin.WeaverPlugin;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import com.github.cc11001100.weavergirl.api.util.ThreadStacks;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.IOException;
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
   * The file export runs on its own thread: the request threads append formatted lines to this
   * queue, and one writer thread drains it, writes a batch and flushes once.
   *
   * <p>It is bounded on purpose. A sink that fires on every request can produce lines faster than
   * a stalled disk can take them; an unbounded queue would then turn a slow disk into an
   * out-of-memory on the request path. When the queue is full the request thread writes the line
   * itself (still correct, just slower), so overload degrades into back-pressure instead of a
   * lost finding.
   */
  static final int FILE_QUEUE_CAPACITY = 8192;

  private final java.util.concurrent.BlockingQueue<String> fileQueue =
      new java.util.concurrent.ArrayBlockingQueue<String>(FILE_QUEUE_CAPACITY);

  /** Drains {@link #fileQueue}; null until a file destination is opened. */
  private Thread fileDrainer;

  /** Set once {@link #destroy()} runs, so the drainer stops after the queue is empty. */
  private volatile boolean closing;

  /**
   * When {@code findingUrl} is set the findings go to a console instead of the JSONL file:
   * the console's ingest API is the product's reporting path, and a file is the offline
   * fallback for a machine that has no console to talk to.
   */
  private String findingUrl;
  private String findingToken;
  private CollectorRemote remote;

  /** The console's heartbeat: a long-lived agent with no finding still proves it runs. */
  private String pingUrl;

  /** Drains the buffer off the request threads; the request path only appends. */
  private final java.util.concurrent.ScheduledExecutorService flusher =
      java.util.concurrent.Executors.newSingleThreadScheduledExecutor(
          runnable -> {
            Thread thread = new Thread(runnable, "open-iast-collector-flush");
            thread.setDaemon(true);
            return thread;
          });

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
    this.findingUrl = context.getConfig("findingUrl", "");
    this.findingToken = context.getConfig("findingToken", "");
    if (findingUrl != null && !findingUrl.trim().isEmpty()) {
      if (findingToken == null || findingToken.trim().isEmpty()) {
        context.getLogger().error("findingUrl is set but findingToken is empty; not exporting", null);
        return;
      }
      // The spool file keeps an unreachable console's window across an application restart.
      this.remote =
          new CollectorRemote(
              findingUrl, findingToken, context.getConfig("spoolFile", defaultSpoolFile()));
      this.remote.setAgentJson(agentJson(context));
      this.remote.reload();
      // The ingest URL always ends in /ingest; the heartbeat is its sibling. Derive it rather
      // than ask the operator for a second setting that can silently disagree with the first.
      this.pingUrl = findingUrl.trim().replaceAll("/+$", "");
      if (this.pingUrl.endsWith("/ingest")) {
        this.pingUrl = this.pingUrl.substring(0, this.pingUrl.length() - "/ingest".length()) + "/ping";
      } else {
        this.pingUrl = null;
      }
      TaintBridge.addObserver(this);
      // The console's project -> application -> service -> API model is fed by the routes this
      // agent can see. Off by config because it registers a ClassFileTransformer, which a
      // restricted host may not allow; on by default because the level is otherwise empty.
      if (context.getConfigBoolean("routeCollectEnabled", true)) {
        registerRouteCollector(context);
      }
      // One POST per batch per second: the agent's request thread only appends, and a console
      // that is slow or down costs the collector nothing but the retry buffer.
      flusher.scheduleWithFixedDelay(this::flushRemote, 1, 1, java.util.concurrent.TimeUnit.SECONDS);
      // A quiet agent (no finding for a while) still proves it runs; a console that shows an
      // idle application as offline is the failure the heartbeat exists to prevent.
      flusher.scheduleWithFixedDelay(this::pingRemote, 10, 20, java.util.concurrent.TimeUnit.SECONDS);
      context.getLogger().info("exporting findings to console " + findingUrl);
      return;
    }
    try {
      String path = context.getConfig("findingFile", "open-iast-findings.jsonl");
      writer =
          new BufferedWriter(
              new OutputStreamWriter(new FileOutputStream(new File(path), true), "UTF-8"));
      startFileDrainer();
      TaintBridge.addObserver(this);
      context.getLogger().info("exporting findings to " + path);
    } catch (Exception e) {
      writer = null;
      context.getLogger().error("could not open the finding file", e);
    }
  }

  /**
   * One thread per plugin instance, draining the queue. Batch-and-flush rather than one flush per
   * line: a request thread that produced eight findings at once costs the disk one write.
   */
  private void startFileDrainer() {
    Thread drainer = new Thread(this::drainFileQueue, "open-iast-collector-file");
    drainer.setDaemon(true);
    this.fileDrainer = drainer;
    drainer.start();
  }

  private void drainFileQueue() {
    while (true) {
      String first = null;
      try {
        first = fileQueue.take();
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        break;
      }
      java.util.List<String> batch = new java.util.ArrayList<String>(64);
      batch.add(first);
      fileQueue.drainTo(batch);
      writeBatch(batch);
      if (closing && fileQueue.isEmpty()) {
        return;
      }
    }
  }

  /** The only place that touches {@link #writer}; one thread runs this, so no lock is needed. */
  private void writeBatch(java.util.List<String> batch) {
    synchronized (writeLock) {
      if (writer == null) {
        return;
      }
      try {
        for (String json : batch) {
          writer.write(json);
          writer.write('\n');
        }
        // One flush per batch, not one per line: the drainer already keeps the lines off the
        // request threads, and a crash loses at most the lines in this batch.
        writer.flush();
      } catch (Exception e) {
        System.err.println("[open-iast-collector] write failed: " + e);
      }
    }
  }

  /**
   * Hand a formatted line to the drainer. It never blocks indefinitely: when the queue is full
   * the calling (request) thread writes the line itself, which is slower but still correct,
   * so a stalled disk becomes back-pressure rather than a lost finding or an OOM.
   */
  private void enqueueFile(String json) {
    if (fileDrainer == null) {
      return;
    }
    if (fileQueue.offer(json)) {
      return;
    }
    java.util.List<String> one = java.util.Collections.singletonList(json);
    writeBatch(one);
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
    // A remote exporter has no file writer; the guard must accept one destination or the other,
    // otherwise the remote branch below is unreachable and every finding is silently dropped.
    // The asynchronous file writer counts as ready too: its queue is drained by its own thread.
    boolean sinkReady = remote != null || writer != null;
    if (!enabled || !sinkReady || sinkKind == null) {
      return;
    }
    String[] grade = DEFAULT_GRADES.get(sinkKind);
    String ruleId = grade == null ? sinkKind : grade[0];
    String severity = grade == null ? "MEDIUM" : grade[1];

    // One bounded capture serves both views: the named caller and the short stack the console
    // renders. Before this the emit paid two whole-stack Throwable traces per finding, and a
    // framework stack makes that grow with depth (28 µs at 200 frames, 79 µs at 600, measured in
    // the base's ThreadStacks). The window is the base's default search budget; the caller this
    // names sits a few frames below the top, so the window is depth past the answer, not before it.
    StackTraceElement[] frames = findingFrames();

    // Everything below builds strings from tainted text (the key, the JSON line, the rendered
    // stack), and with `taint=true` every StringBuilder.append / String.charAt in it would run the
    // engine's propagation. The base's own re-entrancy guard is what it uses to make advice inside
    // String/StringBuilder skip; holding it here makes the export a pure serialisation. Measured on
    // the Spring fixture at 32-way load: 86% of the request threads' samples were in this string
    // building, and the store was being fed propagation ops for the exporter's scratch buffers.
    boolean guarded = TaintBridge.tryEnter();
    try {
      emitFrames(sourceLabel, sinkKind, argument, start, end, ruleId, severity, frames);
    } finally {
      TaintBridge.release(guarded);
    }
  }

  /** The rest of {@link #emit}, run under the base's re-entrancy guard. */
  private void emitFrames(
      String sourceLabel, String sinkKind, String argument, int start, int end,
      String ruleId, String severity, StackTraceElement[] frames) {
    StackTraceElement caller = callerFrame(frames);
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

    String propagationPath = null;
    try {
      // Same emit, same thread: the core's observer runs first because this plugin declares
      // plugin.depends=open-iast, which the loader honours by wiring and initialising the core
      // before this plugin's observer is added. Null means no core recorded a chain for this hit.
      propagationPath =
          com.github.java.sec.openiast.api.PropagationChain.pathFor(
              sinkKind, sourceLabel, start, end);
    } catch (Throwable ignored) {
      // A missing api package drops the chain, never the finding.
    }

    String json =
        json(ruleId, severity, sinkKind, sourceLabel, argument, start, end,
            callerClass, callerMethod, line, traceId, spanId, stackTrace(frames), propagationPath);
    if (findingUrl != null && !findingUrl.trim().isEmpty()) {
      enqueueRemote(json);
      return;
    }
    // The request thread hands its line to the writer thread and returns. Holding a lock around
    // write+flush on the request thread serialises every request that reaches a sink: measured at
    // 32 concurrent requests against a fresh scope per request, the export path added 6.77 of the
    // product layer's 8.6 ms, and at concurrency 1 the same path added 0.14 ms. The line is already
    // formatted here, so the only work left is I/O, which does not belong on the request path.
    enqueueFile(json);
  }

  /** True for a frame the product does not consider application code. */
  private static boolean isEngineOrLibrary(String className) {
    return className.startsWith("com.github.cc11001100.weavergirl.api.taint.")
        || className.startsWith("com.github.java.sec.openiast.")
        || className.startsWith("java.")
        || className.startsWith("javax.")
        || className.startsWith("jdk.")
        || className.startsWith("sun.")
        || className.startsWith("com.sun.")
        || className.startsWith("net.bytebuddy.")
        || className.startsWith("org.eclipse.jetty.")
        || className.startsWith("org.h2.")
        || className.startsWith("com.github.cc11001100.weavergirl.plugins.")
        || className.startsWith("com.github.cc11001100.weavergirl.core.")
        // Frame 0 of a bounded capture is the base's own capture entry point
        // (ThreadStacks.capture), which none of the prefixes above name. Without this the export
        // named ThreadStacks.capture as the caller, measured on the demo once the capture became
        // bounded — the base's exact-name machinery list is what identifies that frame.
        || ThreadStacks.isInfrastructure(className);
  }

  /**
   * The frames one emit reads: a bounded capture, not a whole-stack {@code Throwable}.
   *
   * <p>The caller and the short stack the console renders come from this one array, so one emit
   * pays one walk. The budget is the base's default search budget, the same window its own caller
   * search reads — the caller is always a few frames from the top, so the bound never hides the
   * answer, and a deep framework stack no longer makes the export cost grow with depth.
   *
   * <p>Package-private so a test asserts this shape directly: one bounded capture per emit instead
   * of the two full traces (caller + rendered stack) the export used to pay.
   */
  static StackTraceElement[] findingFrames() {
    return ThreadStacks.capture(FINDING_CAPTURE_BUDGET);
  }

  /** The frames an emit reads; see {@link #findingFrames()}. */
  static final int FINDING_CAPTURE_BUDGET = ThreadStacks.defaultSearchBudget();

  /**
   * The first non-engine, non-library frame: the application code that reached the sink.
   *
   * <p>A frame is preferred when it carries a source line. A sink woven into a method's own body
   * fires at that method's entry, where the class file has no line number, so the first
   * application frame of such an emit is the sink method with {@code -1} (measured:
   * {@code ResponseWriterBean.write(-1)} for a sensor sink, {@code OrderDao.findById(-1)} for an
   * IDOR emit). Naming that frame points a developer at nothing and hides the real caller one
   * frame below, so a {@code -1} frame is only taken when the whole stack is like that.
   */
  /**
   * The same choice over frames the caller already captured, so one emit pays one walk.
   *
   * @param frames the frames from {@link #findingFrames}
   * @return the frame to name, or null when none is application code
   */
  static StackTraceElement callerFrame(StackTraceElement[] frames) {
    StackTraceElement firstApplication = null;
    for (StackTraceElement frame : frames) {
      String className = frame.getClassName();
      if (isEngineOrLibrary(className)) {
        continue;
      }
      if (firstApplication == null) {
        firstApplication = frame;
      }
      if (frame.getLineNumber() >= 0) {
        return frame;
      }
    }
    return firstApplication;
  }

  /**
   * The route the current request entered through, as {@code "GET /orders/42"}, or null when
   * this finding was not produced on a servlet request thread. Read from the ThreadContext the
   * request-entry interceptor populated; best-effort, never throws.
   */
  private static String currentEntryRoute() {
    try {
      Object method = com.github.cc11001100.weavergirl.api.context.ThreadContext.get(
          RequestRouteInterceptor.KEY_METHOD);
      Object uri = com.github.cc11001100.weavergirl.api.context.ThreadContext.get(
          RequestRouteInterceptor.KEY_URI);
      if (uri == null || uri.toString().isEmpty()) {
        return null;
      }
      return (method == null ? "" : method + " ") + uri;
    } catch (Throwable ignored) {
      return null;
    }
  }

  /**
   * The application frames from the entry to the sink, one per line, filtering the engine and
   * library frames the same way the single caller frame is filtered. Bounded to a few frames:
   * a full stack of a deep framework call is noise the console cannot use.
   */
  private static String stackTrace(StackTraceElement[] frames) {
    StringBuilder out = new StringBuilder();
    int kept = 0;
    for (StackTraceElement frame : frames) {
      if (isEngineOrLibrary(frame.getClassName())) {
        continue;
      }
      if (kept > 0) {
        out.append('\n');
      }
      out.append(frame.getClassName()).append('.').append(frame.getMethodName())
          .append('(').append(frame.getLineNumber()).append(')');
      if (++kept >= 12) {
        break;
      }
    }
    return out.length() == 0 ? null : out.toString();
  }

  private static String currentClientIp() {
    try {
      Object ip = com.github.cc11001100.weavergirl.api.context.ThreadContext.get(
          RequestRouteInterceptor.KEY_CLIENT_IP);
      return ip == null ? null : ip.toString();
    } catch (Throwable ignored) {
      return null;
    }
  }

  /**
   * The JSON line. Always called from {@link #emit}, i.e. with the base's re-entrancy guard held
   * (see there): every append below would otherwise run the engine's propagation for the
   * exporter's own scratch buffers.
   */
  private static String json(
      String ruleId, String severity, String sink, String source, String argument,
      int start, int end, String callerClass, String callerMethod, int line,
      String traceId, String spanId, String stackTrace, String propagationPath) {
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
    field(out, "entryRoute", currentEntryRoute()).append(',');
    field(out, "clientIp", currentClientIp()).append(',');
    field(out, "stackTrace", stackTrace).append(',');
    // Sits next to the stack it complements, so narrative detail stays together and "timestamp"
    // stays last. Null travels as JSON null: that is what a finding shipped without the core
    // present to record a chain looks like, and readers must treat it as "no chain known".
    field(out, "propagationPath", propagationPath).append(',');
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
    // One hook is the collector's own: the servlet entry, so a finding can name the route the
    // request entered through (the console links a finding to that API). Everything else the
    // core plugin owns.
    for (String servlet : new String[] {"javax.servlet.http.HttpServlet", "jakarta.servlet.http.HttpServlet"}) {
      registry.register(
          new com.github.cc11001100.weavergirl.api.interceptor.InterceptorDefinition(
              NAME + "-request-route-" + servlet.split("\\.")[0],
              new com.github.cc11001100.weavergirl.api.pointcut.Pointcut(
                  com.github.cc11001100.weavergirl.api.matcher.ClassMatcher.bySuperClass(servlet),
                  com.github.cc11001100.weavergirl.api.matcher.MethodMatcher.byName("service")),
              new RequestRouteInterceptor(),
              /* priority */ 10));
    }
  }

  /**
   * The taint scope id of the emitting thread, or 0. Reflects, not links: the product is compiled
   * against one api jar and may run against another (the base is a separate release line), and a
   * hard link to an accessor an older api lacks would raise NoSuchMethodError at the first
   * finding, silently dropping every export. Absent means "no scope identity", never a failure.
   */
  private static long scopeIdOfTheCurrentThread() {
    try {
      // The context loader, not the bootstrap one: the agent appends the api to the bootstrap
      // search path, but in-process tests resolve it from the test class path, and
      // Class.forName(..., false, null) cannot see that loader. It would report "no accessor" for
      // an api that has one, and every request would then collapse into the trace-less key.
      Class<?> taint =
          Class.forName("com.github.cc11001100.weavergirl.api.taint.Taint", false,
              CollectorPlugin.class.getClassLoader());
      java.lang.reflect.Method method = taint.getMethod("currentScopeId");
      return ((Number) method.invoke(null)).longValue();
    } catch (Throwable absent) {
      return 0L;
    }
  }

  /**
   * Buffer the finding for the next batch. This runs on the application's request thread, so
   * the only work here is an append; the POST runs when the buffer is full.
   */
  private void enqueueRemote(String json) {
    if (remote == null) {
      return;
    }
    remote.add(json);
  }

  /** The {@code "agent":{...}} self-description the console records and shows in its UI. */
  private String agentJson(PluginContext context) {
    StringBuilder out = new StringBuilder(160);
    out.append('{');
    appendJsonField(out, "hostName", context.getConfig("hostName", defaultHostName()))
        .append(',');
    appendJsonField(out, "appName", context.getConfig("appName", defaultAppName()))
        .append(',');
    appendJsonField(out, "appVersion", context.getConfig("appVersion", ""))
        .append(',');
    appendJsonField(out, "productVersion", context.getConfig("productVersion", productVersion()))
        .append(',');
    appendJsonField(out, "projectKey", context.getConfig("projectKey", ""))
        .append(',');
    appendJsonField(out, "serviceName", context.getConfig("serviceName", ""));
    out.append('}');
    return out.toString();
  }

  /** The finding's own JSON escaper is not reusable here; this one is the same rules, simpler. */
  private static StringBuilder appendJsonField(StringBuilder out, String key, String value) {
    out.append('"').append(key).append("\":");
    if (value == null || value.isEmpty()) {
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

  /** The host the JVM runs on; the console shows one agent row per deployment. */
  private static String defaultHostName() {
    try {
      return java.net.InetAddress.getLocalHost().getHostName();
    } catch (Throwable unavailable) {
      return System.getProperty("hostname", System.getProperty("user.name", "unknown-host"));
    }
  }

  /**
   * The application's own name, from the launch line. A standalone jar has no unambiguous
   * "application" otherwise; the console lets the operator rename the row afterwards.
   */
  private static String defaultAppName() {
    try {
      String command = System.getProperty("sun.java.command", "");
      if (!command.isEmpty()) {
        String first = command.split("\\s+")[0];
        String name = new java.io.File(first).getName();
        if (name.endsWith(".jar")) {
          name = name.substring(0, name.length() - ".jar".length());
        }
        if (!name.isEmpty()) {
          return name;
        }
      }
    } catch (Throwable ignored) {
      // Best-effort identity, never a reason to skip reporting.
    }
    return "java-application";
  }

  /**
   * The product version, read from this jar's own build metadata. The base logs which plugin
   * versions run and an older collector against a newer console is exactly what an operator
   * needs to know, so the agent tells the console what it is running.
   */
  static String productVersion() {
    try {
      java.io.InputStream in =
          CollectorPlugin.class.getResourceAsStream(
              "/META-INF/maven/com.github.java.sec/open-iast-collector/pom.properties");
      if (in != null) {
        try {
          java.util.Properties props = new java.util.Properties();
          props.load(in);
          String version = props.getProperty("version");
          if (version != null && !version.trim().isEmpty()) {
            return version.trim();
          }
        } finally {
          in.close();
        }
      }
    } catch (Throwable ignored) {
      // Absent build metadata means "unknown", which the console renders as a dash.
    }
    return "unknown";
  }

  /**
   * Where the spool lives when the console is unreachable. Under the JVM's working directory by
   * default — the same place the JSONL fallback writes — overridable with {@code spoolFile}.
   */
  private static String defaultSpoolFile() {
    return new java.io.File("open-iast-spool.jsonl").getAbsolutePath();
  }

  /**
   * The heartbeat: a quiet agent (no findings for a while) still proves it runs, so the console
   * can keep it ONLINE without waiting for the next finding. One GET, best-effort, off the
   * request thread; a failure is silent because the next tick retries.
   */
  void pingRemote() {
    if (pingUrl == null) {
      return;
    }
    java.net.HttpURLConnection connection = null;
    try {
      connection = (java.net.HttpURLConnection) new java.net.URL(pingUrl).openConnection();
      connection.setRequestMethod("GET");
      connection.setConnectTimeout(3000);
      connection.setReadTimeout(5000);
      connection.setRequestProperty("Authorization", "Bearer " + findingToken);
      int code = connection.getResponseCode();
      if (code / 100 != 2) {
        System.err.println("[open-iast-collector] heartbeat answered HTTP " + code);
      }
    } catch (Throwable e) {
      // A heartbeat is a nicety: the findings channel is what matters, and it retries too.
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }

  /**
   * Register the route collector: a passive {@code ClassFileTransformer} that reads Spring's
   * mapping annotations and hands the routes to {@link CollectorRemote}. Best-effort — a host
   * without an instrumentation handle, or a plugin loaded before any controller, simply reports
   * fewer routes; findings are unaffected.
   */
  private void registerRouteCollector(PluginContext context) {
    try {
      SpringRouteCollector collector = new SpringRouteCollector(remote);
      // Passing every class through the reader is cheap and correct: it returns null (the
      // original bytes, untouched) for anything that does not carry a mapping annotation.
      context.registerTransformer(
          (loader, className, classBeingRedefined, domain, bytes) -> collector.transform(bytes));
      context.getLogger().info("route collection enabled (console asset model)");
    } catch (Throwable e) {
      context.getLogger().warn("route collection unavailable: " + e);
    }
  }

  /**
   * One POST for whatever the client has buffered, on the flusher thread or at shutdown. A
   * console that is down costs an exception and a retry; the finding itself has already
   * returned to the application.
   */
  void flushRemote() {
    try {
      remote.flush();
    } catch (Exception e) {
      System.err.println("[open-iast-collector] upload failed: " + e);
    }
  }

  @Override
  public void destroy() {
    if (findingUrl != null && !findingUrl.trim().isEmpty()) {
      // A bounded shutdown drain: the console may be mid-outage, and an application redeploy
      // must not wait on it. Whatever the drain cannot deliver is spilled to disk for the next
      // start instead of dying with the process.
      flusher.shutdownNow();
      try {
        flusher.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      flushRemote();
      if (remote != null) {
        remote.spill();
      }
      try {
        TaintBridge.removeObserver(this);
      } catch (Throwable ignored) {
        // The bridge is a bootstrap singleton; removal is safe even at shutdown.
      }
      return;
    }
    try {
      TaintBridge.removeObserver(this);
    } catch (Throwable ignored) {
      // The bridge is a bootstrap singleton; removal is safe even at shutdown.
    }
    // Stop taking new work, then let the drainer finish what the request threads already handed
    // over. Without the join, destroy() would close the writer under a drainer still writing, and
    // the late lines (exactly the ones a test asserts) would be lost rather than flushed.
    closing = true;
    Thread drainer = this.fileDrainer;
    if (drainer != null) {
      try {
        drainer.join(5000);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
      if (drainer.isAlive()) {
        drainer.interrupt();
      }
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
