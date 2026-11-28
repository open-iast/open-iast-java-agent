package com.github.java.sec.openiast.common;

/**
 * The three things a rule can describe. The product is built around these: a {@link #SOURCE}
 * introduces untrusted data, a {@link #SINK} is where untrusted data becomes dangerous,
 * a {@link #SANITIZER} is a function whose output can be trusted again.
 *
 * <p>They are an enum rather than three classes because every rule looks the same: a name, a
 * matcher (which class/method), and a behaviour (what to do at that point). Keeping one
 * {@code Rule} type lets one YAML file describe all three, and one registry hold them.
 */
public enum RuleKind {
  SOURCE,
  SINK,
  SANITIZER;

  public static RuleKind parse(String value) {
    if (value == null) {
      return null;
    }
    String upper = value.trim().toUpperCase();
    if ("PROPAGATOR".equals(upper)) {
      // A propagator (a mapper that copies its input to its output) is modelled as a source whose
      // tag comes from the argument rather than the request. Rules express that with a
      // {@code fromArgument} source; the alias is kept for old rule files.
      return SOURCE;
    }
    try {
      return valueOf(upper);
    } catch (IllegalArgumentException ignored) {
      return null;
    }
  }
}
