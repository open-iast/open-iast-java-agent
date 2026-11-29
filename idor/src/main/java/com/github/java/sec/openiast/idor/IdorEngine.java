package com.github.java.sec.openiast.idor;

/**
 * The IDOR engine a host plugin builds once and wires into its rules. It owns the identity
 * configuration, the cross-request {@link ResourceRegistry}, and the one reporter every IDOR
 * finding goes through.
 *
 * <p>Usage from the core plugin:
 * <pre>
 * IdorEngine idor = new IdorEngine(config, reporter).start();
 * // on an `idor:` rule:     new ObjectAccessInterceptor(id, positions, idor.registry(), idor.reporter(), idor.reportMissingCheck())
 * // on an `authorizers:`:   new AuthorizerInterceptor()
 * // on HttpServlet.service: new RequestEntryInterceptor(idor.config())
 * </pre>
 */
public final class IdorEngine {

  private final IdentityResolver.Config config;
  private final ResourceRegistry registry;
  private final IdorReporter reporter;
  private final boolean reportMissingCheck;

  public IdorEngine(IdentityResolver.Config config, IdorReporter reporter, boolean reportMissingCheck) {
    this(config, new ResourceRegistry(10000, 600_000L), reporter, reportMissingCheck);
  }

  public IdorEngine(
      IdentityResolver.Config config,
      ResourceRegistry registry,
      IdorReporter reporter,
      boolean reportMissingCheck) {
    this.config = config == null ? new IdentityResolver.Config() : config;
    this.registry = registry == null ? new ResourceRegistry(10000, 600_000L) : registry;
    this.reporter = reporter;
    this.reportMissingCheck = reportMissingCheck;
  }

  public IdorEngine start() {
    RequestContext.clear();
    return this;
  }

  public void stop() {
    RequestContext.clear();
    registry.clear();
  }

  public IdentityResolver.Config config() {
    return config;
  }

  public ResourceRegistry registry() {
    return registry;
  }

  public IdorReporter reporter() {
    return reporter;
  }

  public boolean reportMissingCheck() {
    return reportMissingCheck;
  }
}
