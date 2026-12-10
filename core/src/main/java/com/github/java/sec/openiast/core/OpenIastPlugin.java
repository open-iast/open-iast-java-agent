package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.InterceptorDefinition;
import com.github.cc11001100.weavergirl.api.matcher.ClassMatcher;
import com.github.cc11001100.weavergirl.api.matcher.MethodMatcher;
import com.github.cc11001100.weavergirl.api.plugin.AbstractPlugin;
import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.pointcut.Pointcut;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import com.github.cc11001100.weavergirl.api.taint.TaintFindings;
import com.github.java.sec.openiast.api.OpenIAST;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RulePackLoader;
import com.github.java.sec.openiast.common.RuleSet;
import com.github.java.sec.openiast.common.SinkCatalog;
import java.util.ArrayList;
import java.util.List;

/**
 * The product plugin. It adds no interception machinery of its own: every hook it needs is an
 * {@link InterceptorDefinition} the base's registry accepts, and every value it tags or checks
 * goes through the base's taint API. What the plugin contributes is the mapping from declarative
 * {@link Rule}s to those definitions, and the grading of the findings the base emits.
 *
 * <p>Wiring, in order:
 * <ol>
 *   <li>{@code init} — read the rule pack and the switches; do nothing that touches the JVM.
 *   <li>{@code isEnabled} — {@code plugins.open-iast.enabled}, default true.
 *   <li>{@code registerInterceptors} — for each class-scoped source, sink and sanitiser rule,
 *       register one definition; then install the sensor transformer for any rule that opts into
 *       it (a sink whose payload must be checked before the call body runs).
 *   <li>{@code destroy} — withdraw the listener and the transformer.
 * </ol>
 *
 * <p>The plugin name is {@code open-iast}; all its configuration is read through
 * {@code plugins.open-iast.*} in YAML or {@code weavergirl.plugin.open-iast.*} as a system
 * property.
 */
public final class OpenIastPlugin extends AbstractPlugin {

  public static final String NAME = "open-iast";

  private volatile RuleSet rules = RuleSet.empty();
  private volatile SinkCatalog sinks = SinkCatalog.defaults();
  private volatile FindingReporter reporter;
  private final FindingStore store = new FindingStore();
  private BaseFindingListener listener;
  private StoreEngine storeEngine;
  private com.github.java.sec.openiast.idor.IdorEngine idorEngine;
  private final List<com.github.cc11001100.weavergirl.api.probe.SinkSensor> sinkSensors =
      new ArrayList<com.github.cc11001100.weavergirl.api.probe.SinkSensor>();
  private final List<com.github.cc11001100.weavergirl.api.probe.CallSiteSensor> callSiteSensors =
      new ArrayList<com.github.cc11001100.weavergirl.api.probe.CallSiteSensor>();
  private PluginContext context;

  @Override
  public String name() {
    return NAME;
  }

  @Override
  public void init(PluginContext context) {
    this.context = context;
    // init runs before isEnabled, and may run while the plugin ends up disabled: read config only.
    RulePackLoader.Loaded loaded = FindingReporter.loadRulePack(context);
    this.rules = FindingReporter.effectiveRules(loaded);
    this.sinks = FindingReporter.effectiveSinks(loaded);
    this.reporter = new FindingReporter(rules, sinks, loaded.getSources(), store);

    // The IDOR engine: identity-resource correlation, orthogonal to taint. Its findings go through
    // the same emit path as everything else (the IdorReporter bridge below).
    this.idorEngine =
        new com.github.java.sec.openiast.idor.IdorEngine(
            idorIdentityConfig(context),
            idorReporter(reporter))
            .start();

    // Publish the product surface for other plugins: they call OpenIAST.tag / OpenIAST.sink.
    OpenIAST.installRules(rules, sinks);
    // The cross-service half: other hooks ask the facade for the outbound taint header.
    OpenIAST.installCrossService(
        new OpenIAST.CrossServiceBridge() {
          @Override
          public String outboundHeader() {
            return CrossServiceTaint.outboundHeader();
          }
        });

    // The tag table the sink interceptor consults: the defaults, merged with any rule-declared
    // tags/untags are applied per rule in SinkInterceptor itself.
    VulnTagTableHolder.set(com.github.java.sec.openiast.common.VulnTagTable.defaults());

    // Grade the base's own findings (SQL, command execution, and any product sink) by listening
    // on its publisher.
    // The graph storage engine: every request is a Trace the source/propagate/sink hooks feed.
    String flowPath = context.getConfig("store.flowFile", "");
    this.storeEngine = new StoreEngine(
        context.getConfigBoolean("store.enabled", true),
        context.getConfigInt("store.checkpointBudget", 0),
        flowPath == null || flowPath.isEmpty() ? null : new java.io.File(flowPath));
    this.storeEngine.install();

    this.listener = BaseFindingListener.install(reporter);
    // TaintFindings.install() is idempotent and makes the base publish iast-finding at all. The
    // servlet plugin calls it in openScope, but a JDBC-only application may never open a scope, so
    // the product installs it here too.
    TaintFindings.install();
    OpenIAST.activate();
  }

  @Override
  public boolean isEnabled(PluginContext context) {
    return context.getConfigBoolean("enabled", true);
  }

  @Override
  public void registerInterceptors(InterceptorRegistry registry) {
    if (reporter == null) {
      return;
    }
    registerRules(registry);
    registerCrossService(registry);
    registerIdorRequestEntry(registry);
    installSensors();
  }

  /**
   * The IDOR identity hook: on each servlet request entry it resolves the caller's identity and
   * resets the per-request IDOR context (a pooled worker must not carry the previous request's
   * identity or authorization flag). Same point as the cross-service hook; it only reads headers
   * and cookies, so it is cheap.
   */
  private void registerIdorRequestEntry(InterceptorRegistry registry) {
    if (idorEngine == null) {
      return;
    }
    for (String servlet : new String[] {"javax.servlet.http.HttpServlet", "jakarta.servlet.http.HttpServlet"}) {
      registry.register(
          new InterceptorDefinition(
              NAME + "-idor-entry-" + servlet.split("\\.")[0],
              new Pointcut(
                  com.github.cc11001100.weavergirl.api.matcher.ClassMatcher.bySuperClass(servlet),
                  com.github.cc11001100.weavergirl.api.matcher.MethodMatcher.byName("service")),
              new com.github.java.sec.openiast.idor.RequestEntryInterceptor(idorEngine.config()),
              /* priority */ 21));
    }
  }

  /** The IDOR identity configuration, read from the plugin config with sensible defaults. */
  private static com.github.java.sec.openiast.idor.IdentityResolver.Config idorIdentityConfig(
      PluginContext context) {
    return new com.github.java.sec.openiast.idor.IdentityResolver.Config()
        .setCookieName(context.getConfig("idor.identityCookie", "JSESSIONID"))
        .setHeaderName(context.getConfig("idor.identityHeader", "X-User-Id"))
        .setAttributeName(context.getConfig("idor.identityAttribute", "openiast.user-id"))
        .useAuthorization(context.getConfigBoolean("idor.identityAuthorization", true));
  }

  /** The IDOR reporter bridge: forwards each IDOR finding to the product's one emit path. */
  private static com.github.java.sec.openiast.idor.IdorReporter idorReporter(
      final FindingReporter reporter) {
    return new com.github.java.sec.openiast.idor.IdorReporter() {
      @Override
      public void report(
          String ruleId, String kind, String resourceKey, String identity, String otherIdentity,
          String className, String methodName) {
        // For 'unsanitised-id' the `identity` argument carries the id's real request source
        // (http.parameter:id) — the taint origin, exactly what IAST reports. For 'cross-identity'
        // it carries the caller identity. Build the finding straight from these, then put it on the
        // shared emit path the collector reads.
        String source = identity;
        if ("unsanitised-id".equals(kind) && (source == null || !source.startsWith("http."))) {
          source = "idor:unsanitised-id";
        }
        if (isActiveScope()) {
          // Emit on the shared path: tag a synthetic carrying value with the source so the base's
          // sink publishes exactly one finding, and the collector writes it. The resourceKey is
          // built from the id, but for a parsed id it may carry no base taint, hence the explicit
          // tag with the source we already resolved.
          Object carrier = resourceKey;
          com.github.cc11001100.weavergirl.api.taint.Taint.untaint(carrier);
          com.github.cc11001100.weavergirl.api.taint.Taint.tag(carrier, source);
          com.github.cc11001100.weavergirl.api.taint.Taint.sink("idor", carrier);
        } else {
          recordIdor(reporter, ruleId, kind, resourceKey, identity, otherIdentity, className, methodName);
        }
      }
    };
  }

  private static boolean isActiveScope() {
    try {
      return com.github.cc11001100.weavergirl.api.taint.Taint.hasScope();
    } catch (Throwable ignored) {
      return false;
    }
  }

  private static void recordIdor(
      FindingReporter reporter, String ruleId, String kind, String resourceKey,
      String identity, String otherIdentity, String className, String methodName) {
    // For 'unsanitised-id' the `identity` argument is the id's real request source; for
    // 'cross-identity' it is the caller identity. Either way it is the finding's source label.
    String source = identity == null ? "idor" : identity;
    reporter.record(
        com.github.java.sec.openiast.common.Finding.builder()
            .ruleId(ruleId)
            .kind(com.github.java.sec.openiast.common.RuleKind.IDOR)
            .severity(com.github.java.sec.openiast.common.Severity.HIGH)
            .sinkKind("idor")
            .source(source)
            .argument(resourceKey)
            .callSite(className, methodName, -1)
            .description(
                "cross-identity".equals(kind)
                    ? "resource " + resourceKey + " also accessed by " + otherIdentity
                    : "request-supplied id reached object access un-sanitised")
            .timestampMs(System.currentTimeMillis())
            .build());
  }

  /**
   * The servlet-entry hook that restores a cross-service taint summary. It sits on
   * {@code HttpServlet.service} at a priority above the base servlet plugin's (10), so the base has
   * opened the taint scope and captured the request's own values before this adds the upstream
   * labels on top. It is a capability hook, so it is on whenever the plugin is enabled.
   */
  private void registerCrossService(InterceptorRegistry registry) {
    InterceptorDefinition definition =
        new InterceptorDefinition(
            NAME + "-cross-service",
            new Pointcut(
                com.github.cc11001100.weavergirl.api.matcher.ClassMatcher.bySuperClass(
                    "javax.servlet.http.HttpServlet"),
                com.github.cc11001100.weavergirl.api.matcher.MethodMatcher.byName("service")),
            new CrossServiceInterceptor(),
            /* priority */ 20);
    registry.register(definition);
    // Jakarta namespace (Jakarta EE 9+) for apps on the modern servlet API.
    InterceptorDefinition jakarta =
        new InterceptorDefinition(
            NAME + "-cross-service-jakarta",
            new Pointcut(
                com.github.cc11001100.weavergirl.api.matcher.ClassMatcher.bySuperClass(
                    "jakarta.servlet.http.HttpServlet"),
                com.github.cc11001100.weavergirl.api.matcher.MethodMatcher.byName("service")),
            new CrossServiceInterceptor(),
            /* priority */ 20);
    registry.register(jakarta);
  }

  /** Turns each class-scoped rule into one definition and hands it to the base's registry. */
  private void registerRules(InterceptorRegistry registry) {
    int registered = 0;
    for (Rule rule : rules.all()) {
      if (rule.getKind() == null || !rule.isEnabled()) {
        continue;
      }
      if (!rule.getMatcher().hasClass()) {
        // A rule with no pointcut only fixes grading; the catalogue already carries it.
        continue;
      }
      ClassMatcher classMatcher = classMatcher(rule);
      String[] methods = namedMethods(rule);
      if (methods.length > 1) {
        // One definition per named method: the base's planning path decomposes only a pointcut
        // with an ANY class half (a class-aware OR is filtered before its operands are seen), so
        // "service or doFilter" is expressed as several definitions sharing the class matcher. Each
        // definition's name carries the method, because the registry keys definitions by name and a
        // second definition with the first's id would replace it rather than add to it.
        for (String method : methods) {
          InterceptorDefinition definition =
              definitionFor(rule, new Pointcut(classMatcher, MethodMatcher.byName(method)));
          if (definition == null) {
            continue;
          }
          registry.register(
              new InterceptorDefinition(
                  definition.getName() + "-" + method,
                  definition.getPointcut(),
                  definition.getInterceptor(),
                  definition.getPriority(),
                  definition.getAdviceMode(),
                  definition.isCallSiteTracking()));
          registered++;
        }
        continue;
      }
      // One named method (or none, meaning the whole class / every method).
      InterceptorDefinition definition =
          definitionFor(rule, pointcut(rule, classMatcher, methods.length == 1 ? methods[0] : null));
      if (definition == null) {
        continue;
      }
      registry.register(definition);
      registered++;
    }
    if (registered > 0 && context != null) {
      context.getLogger().info("registered " + registered + " interceptor definition(s) from rules");
    }
  }

  /** The literal method names a rule names through {@code methods:}, or an empty array. */
  private static String[] namedMethods(Rule rule) {
    if (rule.getMatcher().getMethodName() != null
        || rule.getMatcher().getMethodPattern() != null) {
      return new String[0];
    }
    return rule.getMatcher().getMethods();
  }

  private InterceptorDefinition definitionFor(Rule rule, Pointcut pointcut) {
    String name = NAME + "-" + rule.getId();

    switch (rule.getKind()) {
      case SOURCE:
        return new InterceptorDefinition(name, pointcut, new SourceInterceptor(rule));
      case SINK:
        {
          if (!rule.getMatcher().hasMethod()) {
            // A class-only sink rule would need every method; leave it to the sensor path or a
            // method name in the rule, rather than weaving the whole class.
            return null;
          }
          return new InterceptorDefinition(
              name,
              pointcut,
              new SinkInterceptor(
                  rule.getId(),
                  sinkKindOf(rule),
                  rule.getPositions(),
                  sinks,
                  reporter,
                  rule.getTags(),
                  rule.getUntags()));
        }
      case SANITIZER:
        {
          com.github.java.sec.openiast.common.TaintTag sanitizerTag =
              com.github.java.sec.openiast.common.TaintTag.parse(rule.getTag());
          return new InterceptorDefinition(
              name, pointcut, new TaggingSanitizerInterceptor(sanitizerTag));
        }
      case PROPAGATOR:
        {
          if (!rule.getMatcher().hasMethod()) {
            return null;
          }
          return new InterceptorDefinition(name, pointcut, new PropagatorInterceptor(rule));
        }
      case IDOR:
        {
          if (!rule.getMatcher().hasMethod() || idorEngine == null) {
            return null; // an object access the rule does not name is not one we can judge
          }
          return new InterceptorDefinition(
              name,
              pointcut,
              new com.github.java.sec.openiast.idor.ObjectAccessInterceptor(
                  rule.getId(),
                  rule.getPositions(),
                  idorEngine.registry(),
                  idorEngine.reporter()));
        }
      case AUTHORIZER:
        return new InterceptorDefinition(
            name,
            pointcut,
            new com.github.java.sec.openiast.idor.AuthorizerInterceptor(rule.getPositions()));
      default:
        return null;
    }
  }

  /**
   * The base class matcher a rule's class half becomes. Selection order is most-specific first:
   * a literal name, a name regex, a superclass, an interface, an annotation. The names stay
   * strings the base resolves against the loaded class, so a rule pack can name
   * {@code javax.servlet.http.HttpServlet} without the plugin shipping a servlet interceptor.
   */
  private static ClassMatcher classMatcher(Rule rule) {
    com.github.java.sec.openiast.common.RuleMatcher m = rule.getMatcher();
    if (m.getClassName() != null) {
      return ClassMatcher.byName(m.getClassName());
    }
    if (m.getClassPattern() != null) {
      return ClassMatcher.byNamePattern(m.getClassPattern());
    }
    if (m.getSuperClass() != null) {
      return ClassMatcher.bySuperClass(m.getSuperClass());
    }
    if (m.getInterfaceClass() != null) {
      return ClassMatcher.byInterface(m.getInterfaceClass());
    }
    if (m.getClassAnnotation() != null) {
      return ClassMatcher.byAnnotation(m.getClassAnnotation());
    }
    return ClassMatcher.any();
  }

  /**
   * The rule's full pointcut: the class half and the method half. {@code singleMethod} is set when
   * the caller already derived one name from a {@code methods:} list (one definition per name), so
   * this method then only has to build the pointcut; otherwise it uses the rule's single method
   * name, method pattern or the whole class.
   */
  private static Pointcut pointcut(Rule rule, ClassMatcher classMatcher, String singleMethod) {
    if (singleMethod != null) {
      return new Pointcut(classMatcher, MethodMatcher.byName(singleMethod));
    }
    return new Pointcut(classMatcher, methodMatcher(rule));
  }

  private static MethodMatcher methodMatcher(Rule rule) {
    if (rule.getMatcher().getMethodName() != null) {
      return MethodMatcher.byName(rule.getMatcher().getMethodName());
    }
    if (rule.getMatcher().getMethodPattern() != null) {
      return MethodMatcher.byNamePattern(rule.getMatcher().getMethodPattern());
    }
    return MethodMatcher.any();
  }

  private static String sinkKindOf(Rule rule) {
    String sinkKind = rule.getSinkKind();
    return sinkKind == null || sinkKind.isEmpty() ? rule.getId() : sinkKind;
  }

  /**
   * The sink-rule half done through the base's sensor registry instead of a product-owned
   * transformer. Two declarations, both data:
   *
   * <ul>
   *   <li>{@code sensor: true} — the base weaves one {@code Taint.sink} call into the named
   *       method's own body, before it runs (a response writer that flushes, a URL that connects).
   *   <li>{@code callSite: true} — the base weaves the check into the <em>callers</em> of a
   *       callee the product cannot weave ({@code Runtime.exec}, a library's connect method).
   * </ul>
   *
   * <p>{@code block: true} turns either declaration into a RASP decision: a hit is reported, then
   * the call is refused. The refusal shape (zero value vs {@code TaintBlockedException}) is the
   * engine-wide setting, read from {@code blockThrows}.
   *
   * <p>The base's registry governs retransform safety, class filters, late-loaded subclasses and
   * lifecycle; the product no longer ships a {@code ClassFileTransformer} for this. A host whose
   * context has no instrumentation handle gets the interceptor half only — the rules that name a
   * method still report after the call.
   */
  private void installSensors() {
    if (context == null || rules == null) {
      return;
    }
    if (context.getConfigBoolean("blockThrows", false)) {
      com.github.cc11001100.weavergirl.api.taint.Taint.setBlockThrows(true);
    }
    for (com.github.cc11001100.weavergirl.api.probe.SinkSensor sensor
        : SinkSensors.sinkSensors(rules)) {
      try {
        context.registerSinkSensor(sensor);
        sinkSensors.add(sensor);
      } catch (Throwable e) {
        context.getLogger().warn("could not register a sink sensor: " + e);
      }
    }
    for (com.github.cc11001100.weavergirl.api.probe.CallSiteSensor sensor
        : SinkSensors.callSiteSensors(rules)) {
      try {
        context.registerCallSiteSensor(sensor);
        callSiteSensors.add(sensor);
      } catch (Throwable e) {
        context.getLogger().warn("could not register a call-site sensor: " + e);
      }
    }
  }

  @Override
  public void destroy() {
    StoreEngine.uninstall();
    storeEngine = null;
    OpenIAST.deactivate();
    if (idorEngine != null) {
      idorEngine.stop();
      idorEngine = null;
    }
    if (listener != null) {
      BaseFindingListener.uninstall(listener);
      listener = null;
    }
    // The base withdraws sensors registered through it when the plugin unloads or is destroyed;
    // the local lists only exist so a test can observe what this plugin contributed.
    sinkSensors.clear();
    callSiteSensors.clear();
  }

  // --- accessors for tests and exporters ---

  public FindingStore store() {
    return store;
  }

  /** The sink sensors this plugin declared through the base's registry (for a test). */
  public List<com.github.cc11001100.weavergirl.api.probe.SinkSensor> sinkSensors() {
    return new ArrayList<com.github.cc11001100.weavergirl.api.probe.SinkSensor>(sinkSensors);
  }

  /** The call-site sensors this plugin declared through the base's registry (for a test). */
  public List<com.github.cc11001100.weavergirl.api.probe.CallSiteSensor> callSiteSensors() {
    return new ArrayList<com.github.cc11001100.weavergirl.api.probe.CallSiteSensor>(
        callSiteSensors);
  }

  public FindingReporter reporter() {
    return reporter;
  }
}
