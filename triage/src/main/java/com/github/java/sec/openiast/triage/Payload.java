package com.github.java.sec.openiast.triage;

import java.util.regex.Pattern;

/**
 * Recognises a sink's typical exploit payloads in a value, and the shape of a harmless scalar. This
 * is the content signal the heuristic model uses: a value that already looks like `' OR 1=1--` in a
 * SQL sink is more likely exploitable than `1234`.
 *
 * <p>It is deliberately conservative — a hit raises confidence, it never decides alone — because a
 * good payload proves the value <em>could</em> break out, not that the sink accepts it.
 */
final class Payload {

  private Payload() {}

  private static final Pattern SQL =
      Pattern.compile("(?i)('\\s*(or|and)\\s|union\\s+select|;\\s*--|--\\s|\\bor\\s+1=1|sleep\\(|benchmark\\()");
  private static final Pattern XSS =
      Pattern.compile("(?i)(<script|onerror\\s*=|onload\\s*=|javascript:|<img\\s+src|\\{\\{|\\$\\{)");
  private static final Pattern COMMAND =
      Pattern.compile("(;\\s*cat|;\\s*id|\\|\\s*id|&&|\\|\\||\\$\\(|`|;\\s*ls|;\\s*whoami)");
  private static final Pattern PATH =
      Pattern.compile("(../|..\\\\|/etc/passwd|%2e%2e|\\\\..\\\\)");
  private static final Pattern TEMPLATE = Pattern.compile("(\\{\\{|\\$\\{|<%=|#\\{)");
  private static final Pattern LDAP = Pattern.compile("(\\*\\)\\(|\\|\\()");
  private static final Pattern SSRF =
      Pattern.compile("(?i)(http://|https://|\\bfile://|gopher://|dict://)");
  private static final Pattern REDIRECT =
      Pattern.compile("(?i)(^//|^http://|^https://|javascript:)");

  private static final Pattern NUMBER = Pattern.compile("[+-]?\\d+(.\\d+)?");
  private static final Pattern WORD = Pattern.compile("[A-Za-z0-9_-]{1,64}");

  /** Whether the value carries a payload typical for this sink kind. */
  static boolean matches(String sinkKind, String value) {
    if (value == null || value.isEmpty() || sinkKind == null) {
      return false;
    }
    switch (sinkKind) {
      case "sql":
      case "hql":
      case "nosql":
        return SQL.matcher(value).find();
      case "xss":
        return XSS.matcher(value).find();
      case "command-execution":
        return COMMAND.matcher(value).find();
      case "path-traversal":
      case "file-write":
        return PATH.matcher(value).find();
      case "template":
      case "el":
        return TEMPLATE.matcher(value).find();
      case "ldap":
        return LDAP.matcher(value).find();
      case "ssrf":
        return SSRF.matcher(value).find();
      case "redirect":
        return REDIRECT.matcher(value).find();
      default:
        return false;
    }
  }

  /** A value that is a plain number or short identifier: hard to drive an injection sink with. */
  static boolean isHarmlessScalar(String value) {
    if (value == null) {
      return false;
    }
    String trimmed = value.trim();
    return NUMBER.matcher(trimmed).matches() || WORD.matcher(trimmed).matches();
  }
}
