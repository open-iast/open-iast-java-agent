package com.github.java.sec.openiast.common;

/** The defaults the product ships when no rule pack is supplied: the base's own source and sinks. */
public final class DefaultRules {

  private DefaultRules() {}

  /**
   * Rules that need no application-specific pointcut: they tell the product how to grade the
   * findings the base already emits (SQL, command execution, and the base's HTTP sources).
   *
   * <p>Everything that requires knowing an application's classes is left to a rule pack; shipping a
   * guess about a framework's package names produces false matches. The categories here are the
   * ones the audit called out as always present.
   */
  public static RuleSet rules() {
    return RuleSet.of(
        java.util.Arrays.asList(
            Rule.builder()
                .id("builtin-sql")
                .kind(RuleKind.SINK)
                .sinkKind("sql")
                .severity("HIGH")
                .description("Attacker data reached a SQL statement (reported by the JDBC plugin).")
                .build(),
            Rule.builder()
                .id("builtin-command")
                .kind(RuleKind.SINK)
                .sinkKind("command-execution")
                .severity("CRITICAL")
                .description("Attacker data reached process execution (reported by the taint advice).")
                .build()));
  }

  /** Sink labels whose pointcut needs the application: what a rule pack adds. */
  public static SinkCatalog sinks() {
    return SinkCatalog.defaults();
  }
}
