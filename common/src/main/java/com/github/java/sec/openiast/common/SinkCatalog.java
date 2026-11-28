package com.github.java.sec.openiast.common;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * How the product grades a sink the base reports. The base knows a value reached {@code sql} or
 * {@code command-execution} but not how bad that is; this catalogue turns the sink label into a
 * rule id and a severity.
 *
 * <p>Entries are keyed by the sink label the engine records ({@link Rule#getSinkKind()}). A
 * product sink registered by the plugin (XSS, SSRF, …) carries its own severity on the finding, so
 * it does not need an entry here; the catalogue is for sinks the *base* emits.
 */
public final class SinkCatalog {

  private final Map<String, SinkEntry> entries;

  private SinkCatalog(Map<String, SinkEntry> entries) {
    this.entries = Collections.unmodifiableMap(entries);
  }

  public static SinkCatalog of(Collection<SinkEntry> entries) {
    Map<String, SinkEntry> map = new LinkedHashMap<String, SinkEntry>();
    for (SinkEntry entry : entries) {
      map.put(entry.getSinkKind(), entry);
    }
    return new SinkCatalog(map);
  }

  /** The default grading for the sinks the base emits today. */
  public static SinkCatalog defaults() {
    return of(
        java.util.Arrays.asList(
            SinkEntry.builder()
                .sinkKind("sql")
                .ruleId("sql-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached a SQL statement; possible SQL injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("command-execution")
                .ruleId("command-injection")
                .severity(Severity.CRITICAL)
                .description("Attacker-controlled data reached process execution; possible command injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("xss")
                .ruleId("xss")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data was written to the HTTP response; possible XSS.")
                .build(),
            SinkEntry.builder()
                .sinkKind("ssrf")
                .ruleId("ssrf")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data became an outbound URL; possible SSRF.")
                .build(),
            SinkEntry.builder()
                .sinkKind("template")
                .ruleId("template-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached a template engine; possible template injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("ldap")
                .ruleId("ldap-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached a directory lookup; possible LDAP/JNDI injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("deserialization")
                .ruleId("unsafe-deserialization")
                .severity(Severity.CRITICAL)
                .description("Attacker-controlled data reached deserialization; possible RCE.")
                .build(),
            SinkEntry.builder()
                .sinkKind("path-traversal")
                .ruleId("path-traversal")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached a filesystem path; possible path traversal.")
                .build(),
            SinkEntry.builder()
                .sinkKind("redirect")
                .ruleId("open-redirect")
                .severity(Severity.MEDIUM)
                .description("Attacker-controlled data reached a redirect target; possible open redirect.")
                .build()));
  }

  public SinkEntry get(String sinkKind) {
    return entries.get(sinkKind);
  }

  /** Convenience for the one lookup the reporter does on every finding. */
  public SinkEntry grade(String sinkKind) {
    return entries.get(sinkKind);
  }

  public Map<String, SinkEntry> all() {
    return entries;
  }

  /** Merge two catalogues; {@code overrides} wins on a duplicate sink kind. */
  public SinkCatalog merge(SinkCatalog overrides) {
    Map<String, SinkEntry> map = new LinkedHashMap<String, SinkEntry>(entries);
    map.putAll(overrides.entries);
    return new SinkCatalog(map);
  }
}
