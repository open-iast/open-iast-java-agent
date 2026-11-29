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
                .build(),
            // Sink labels HXSecurity's DongTai also tracks (VulnType, tracked=true); the product
            // ships default grading so a rule or a hook that reports one is graded out of the box.
            SinkEntry.builder()
                .sinkKind("hql")
                .ruleId("hql-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached an HQL/JPQL query; possible HQL injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("xpath")
                .ruleId("xpath-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached an XPath expression; possible XPath injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("xxe")
                .ruleId("xxe")
                .severity(Severity.HIGH)
                .description("Attacker-controlled XML was parsed with external entities enabled; possible XXE.")
                .build(),
            SinkEntry.builder()
                .sinkKind("jndi")
                .ruleId("jndi-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached a JNDI lookup name; possible JNDI injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("nosql")
                .ruleId("nosql-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached a NoSQL query; possible NoSQL injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("smtp")
                .ruleId("smtp-injection")
                .severity(Severity.MEDIUM)
                .description("Attacker-controlled data reached message headers; possible SMTP injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("el")
                .ruleId("el-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached an expression-language evaluator; possible EL injection.")
                .build(),
            SinkEntry.builder()
                .sinkKind("reflection")
                .ruleId("reflection-injection")
                .severity(Severity.HIGH)
                .description("Attacker-controlled data reached reflective class/method resolution.")
                .build(),
            SinkEntry.builder()
                .sinkKind("file-write")
                .ruleId("file-write")
                .severity(Severity.MEDIUM)
                .description("Attacker-controlled data became a file write path/content.")
                .build(),
            SinkEntry.builder()
                .sinkKind("redos")
                .ruleId("redos")
                .severity(Severity.LOW)
                .description("Attacker-controlled data was compiled into a regular expression; possible ReDoS.")
                .build(),
            SinkEntry.builder()
                .sinkKind("idor")
                .ruleId("idor")
                .severity(Severity.HIGH)
                .description("A request-supplied object id reached an object access with no "
                    + "authorization check in this request; possible Insecure Direct Object Reference.")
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
