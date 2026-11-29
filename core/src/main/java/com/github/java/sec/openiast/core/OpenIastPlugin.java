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
  private com.github.java.sec.openiast.idor.IdorEngine idorEngine;
  private com.github.cc11001100.weavergirl.api.plugin.InstrumentationHandle.Retransformation
      sensorRegistration;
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
    installSensorTransformer();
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
        // IDOR is a taint flow judged here: resourceKey was built from the request id, so the base's
        // string engine copied the id's source (http.parameter:id) onto it. Keep that source for
        // the finding (it names the taint origin) but add the IDOR label and emit on the shared
        // sink path the collector reads.
        if (isActiveScope()) {
          java.util.List<String> idSources =
              new java.util.ArrayList<String>(com.github.cc11001100.weavergirl.api.taint.Taint.sources(resourceKey));
          boolean hasRequestSource = false;
          for (String s : idSources) {
            if (s != null && s.startsWith("http.")) {
              hasRequestSource = true;
              break;
            }
          }
          if (!hasRequestSource) {
            // The id carried no request source (an identity-only cross-identity signal): emit on
            // a synthetic IDOR label so the finding still says what it is.
            com.github.cc11001100.weavergirl.api.taint.Taint.tag(resourceKey, "idor:" + kind);
          }
          // Emit on the shared sink path. When the id carried http.parameter:id, that is the one
          // source the finding reports — the true taint origin, the IAST reading of the flow.
          com.github.cc11001100.weavergirl.api.taint.Taint.sink("idor", resourceKey);
          recordIdor(reporter, ruleId, kind, resourceKey, identity, otherIdentity, className, methodName,
              idSources);
        } else {
          // No scope (a scheduled job or a unit test): record straight into the store.
          recordIdor(reporter, ruleId, kind, resourceKey, identity, otherIdentity, className, methodName,
              java.util.Collections.<String>emptyList());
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
      String identity, String otherIdentity, String className, String methodName,
      java.util.List<String> idSources) {
    // The source is the id's real taint origin (http.parameter:id ...) when known — this is the
    // IAST reading: the tainted request input reached the sink. Falls back to the identity label
    // for a purely identity-driven cross-identity finding.
    String source = null;
    for (String s : idSources) {
      if (s != null && s.startsWith("http.")) {
        source = s;
        break;
      }
    }
    if (source == null) {
      source = identity == null ? "idor" : identity;
    }
    reporter.record(
        com.github.java.sec.openiast.common.Finding.builder()
            .ruleId(ruleId)
            .kind(com.github.java.sec.openiast.common.RuleKind.IDOR)
            .severity(
                "cross-identity".equals(kind)
                    ? com.github.java.sec.openiast.common.Severity.HIGH
                    : com.github.java.sec.openiast.common.Severity.HIGH)
            .sinkKind("idor")
            .source(source)
            .argument(resourceKey)
            .callSite(className, methodName, -1)
            .description(
                "cross-identity".equals(kind)
                    ? "resource " + resourceKey + " also accessed by " + otherIdentity
                    : "request-supplied id reached object access un-sanitised (no authorizer)")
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
      InterceptorDefinition definition = definitionFor(rule);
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

  private InterceptorDefinition definitionFor(Rule rule) {
    ClassMatcher classMatcher =
        rule.getMatcher().getClassName() != null
            ? ClassMatcher.byName(rule.getMatcher().getClassName())
            : ClassMatcher.byNamePattern(rule.getMatcher().getClassPattern());
    MethodMatcher methodMatcher = methodMatcher(rule);
    Pointcut pointcut = new Pointcut(classMatcher, methodMatcher);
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
   * Sink rules whose target must be checked before the call body runs (a response writer flushes,
   * a URL open connects, a template evaluates). Such a rule sets {@code sensor: true}; the sink
   * kind selects the check. This half is independent of the interceptor half: a rule may be
   * registered both ways if it wants.
   */
  private void installSensorTransformer() {
    List<SensorTransformer.SensorSpec> specs = new ArrayList<SensorTransformer.SensorSpec>();
    for (Rule rule : rules.all()) {
      if (rule.getKind() != RuleKind.SINK || !rule.isEnabled() || !rule.isSensor()) {
        continue;
      }
      if (rule.getMatcher().getClassName() == null || rule.getMatcher().getMethodName() == null) {
        continue;
      }
      // The sensor check takes a parameter, so only parameter positions apply; O/R are not
      // checkable before the call body runs. An empty list defaults to the first parameter.
      java.util.List<Integer> parameters = new ArrayList<Integer>();
      for (com.github.java.sec.openiast.common.TaintPosition p : rule.getPositions()) {
        if (p.isParameter()) {
          parameters.add(p.getParameterIndex());
        }
      }
      int[] argumentIndexes = new int[parameters.size()];
      for (int i = 0; i < argumentIndexes.length; i++) {
        argumentIndexes[i] = parameters.get(i);
      }
      for (int index : argumentIndexes.length == 0 ? new int[] {0} : argumentIndexes) {
        specs.add(
            new SensorTransformer.SensorSpec(
                rule.getMatcher().getClassName(),
                rule.getMatcher().getMethodName(),
                index,
                sinkKindOf(rule)));
      }
    }
    if (specs.isEmpty()) {
      return;
    }
    if (context == null || context.getInstrumentation() == null) {
      return; // no handle: the interceptor half still runs if the rule names a method
    }
    try {
      sensorRegistration = context.registerTransformer(SensorTransformer.fromSpecs(specs));
    } catch (Throwable e) {
      context.getLogger().warn("could not register the sensor transformer: " + e);
    }
  }

  @Override
  public void destroy() {
    OpenIAST.deactivate();
    if (idorEngine != null) {
      idorEngine.stop();
      idorEngine = null;
    }
    if (listener != null) {
      BaseFindingListener.uninstall(listener);
      listener = null;
    }
    if (sensorRegistration != null) {
      sensorRegistration.close();
      sensorRegistration = null;
    }
  }

  // --- accessors for tests and exporters ---

  public FindingStore store() {
    return store;
  }

  public FindingReporter reporter() {
    return reporter;
  }
}
