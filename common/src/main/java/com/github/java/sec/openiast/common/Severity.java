package com.github.java.sec.openiast.common;

/**
 * Severity of a finding. The base's taint engine records only that a value reached a sink; the
 * product decides how bad that is. A rule declares its severity, and an finding that arrives
 * without one (a sink the base reports but no rule graded) is reported as {@link #MEDIUM}.
 */
public enum Severity {
  CRITICAL(4),
  HIGH(3),
  MEDIUM(2),
  LOW(1),
  INFO(0);

  private final int rank;

  Severity(int rank) {
    this.rank = rank;
  }

  public int rank() {
    return rank;
  }

  /** Parses a rule's severity string, case-insensitively, defaulting to {@link #MEDIUM}. */
  public static Severity parse(String value, Severity fallback) {
    if (value == null || value.isEmpty()) {
      return fallback;
    }
    try {
      return valueOf(value.trim().toUpperCase());
    } catch (IllegalArgumentException ignored) {
      return fallback;
    }
  }
}
