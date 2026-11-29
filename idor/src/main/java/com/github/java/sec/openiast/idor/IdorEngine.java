package com.github.java.sec.openiast.idor;

/**
 * The IDOR engine a host plugin builds once and wires into its rules. It owns the identity
 * configuration, the cross-request {@link ResourceRegistry}, and the one reporter every IDOR
 * finding goes through.
 *
 * <p>The judgement itself is the general taint rule applied to object access: a request-tainted
 * id reaching an object access without an authorizer having sanitised it is the finding. An
 * authorizer rule registered as {@link AuthorizerInterceptor} clears the taint, exactly as a
 * sanitiser clears a source. See {@link ObjectAccessInterceptor}.
 */
public final class IdorEngine {

  private final IdentityResolver.Config config;
  private final ResourceRegistry registry;
  private final IdorReporter reporter;

  public IdorEngine(IdentityResolver.Config config, IdorReporter reporter) {
    this(config, new ResourceRegistry(10000, 600_000L), reporter);
  }

  public IdorEngine(
      IdentityResolver.Config config, ResourceRegistry registry, IdorReporter reporter) {
    this.config = config == null ? new IdentityResolver.Config() : config;
    this.registry = registry == null ? new ResourceRegistry(10000, 600_000L) : registry;
    this.reporter = reporter;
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
}
