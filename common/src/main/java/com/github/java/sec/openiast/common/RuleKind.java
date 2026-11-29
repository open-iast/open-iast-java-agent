package com.github.java.sec.openiast.common;

/**
 * The four things a rule can describe. A {@link #SOURCE} introduces untrusted data into a request,
 * a {@link #PROPAGATOR} carries taint from one call slot to another (a mapper, a serializer, a
 * {@code Map.put}, a DTO copy), a {@link #SINK} is where tainted data becomes dangerous, and a
 * {@link #SANITIZER} makes a value safe again (optionally for one vuln kind only, via a tag).
 *
 * <p>PROPAGATOR was previously aliased to SOURCE with a {@code fromArgument} flag. That conflated
 * "this value is attacker data" with "this value carries attacker data from over there", and it
 * only worked for a method returning the mapped value. A mapper that writes into a field, a
 * {@code Map.put(k, v)}, an in-place builder — none of those return anything, so the old shape
 * missed them. A distinct PROPAGATOR kind can name a source slot and a target slot explicitly.
 */
public enum RuleKind {
  SOURCE,
  PROPAGATOR,
  SINK,
  SANITIZER,
  /** Insecure Direct Object Reference: an id-like request value reaching an object access. */
  IDOR,
  /** A method that proves the caller may access an object (an ownership/authorization check). */
  AUTHORIZER;

  public static RuleKind parse(String value) {
    if (value == null) {
      return null;
    }
    try {
      return valueOf(value.trim().toUpperCase());
    } catch (IllegalArgumentException ignored) {
      return null;
    }
  }
}
