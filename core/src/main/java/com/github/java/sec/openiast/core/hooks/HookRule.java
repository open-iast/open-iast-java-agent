package com.github.java.sec.openiast.core.hooks;

/**
 * One cut-point as the console holds it: the base's pointcut expression plus what the agent
 * should do with it. The agent never parses the pointcut itself — the base's
 * {@code PointcutParser} does, and a parse failure is reported, never applied.
 *
 * @since 0.1.0
 */
public final class HookRule {

  private final long id;
  private final String name;
  /** CLASS / METHOD / FIELD / CATCH: the base's join-point kind. */
  private final String kind;
  /** The base's pointcut expression, verbatim from the console. */
  private final String pointcut;
  /** The base's AdviceMode name, or a product advice tag. */
  private final String adviceMode;
  /** Free-form JSON attributes (rule id, sink kind, severity, labels); the agent passes it on. */
  private final String attributes;
  private final boolean enabled;
  private final int version;

  public HookRule(
      long id,
      String name,
      String kind,
      String pointcut,
      String adviceMode,
      String attributes,
      boolean enabled,
      int version) {
    this.id = id;
    this.name = name;
    this.kind = kind;
    this.pointcut = pointcut;
    this.adviceMode = adviceMode;
    this.attributes = attributes;
    this.enabled = enabled;
    this.version = version;
  }

  public long id() {
    return id;
  }

  public String name() {
    return name;
  }

  public String kind() {
    return kind;
  }

  public String pointcut() {
    return pointcut;
  }

  public String adviceMode() {
    return adviceMode;
  }

  public String attributes() {
    return attributes;
  }

  public boolean enabled() {
    return enabled;
  }

  public int version() {
    return version;
  }

  @Override
  public String toString() {
    return "HookRule{#" + id + " " + name + " " + kind + " " + pointcut + " v" + version + '}';
  }
}
