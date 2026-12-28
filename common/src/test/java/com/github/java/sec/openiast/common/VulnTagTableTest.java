package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * The default per-vulnerability tag table. Each entry decides whose encoded value is exempt; a
 * wrong entry either silences a real finding (a neutralised-looking value is still exploitable) or
 * floods the report with encoded payloads the sink would never parse.
 *
 * <p>Only UNTRUSTED is required; the value's tag set carries the encodings a sanitiser stamped.
 */
class VulnTagTableTest {

  private static Set<TaintTag> tags(TaintTag... stamped) {
    Set<TaintTag> set = EnumSet.of(TaintTag.UNTRUSTED);
    Collections.addAll(set, stamped);
    return set;
  }

  private static void assertFires(String sinkKind, TaintTag... stamped) {
    assertTrue(
        VulnTagTable.defaults().get(sinkKind).fires(tags(stamped)),
        sinkKind + " should fire for " + java.util.Arrays.toString(stamped));
  }

  private static void assertExempt(String sinkKind, TaintTag... stamped) {
    assertFalse(
        VulnTagTable.defaults().get(sinkKind).fires(tags(stamped)),
        sinkKind + " should be exempt for " + java.util.Arrays.toString(stamped));
  }

  @Test
  void everykindRequiresUntrustedAndOnlyUntrusted() {
    // A value carrying no UNTRUSTED tag is not attacker data, whatever else it carries.
    assertFalse(VulnTagTable.defaults().get("sql").fires(EnumSet.of(TaintTag.SQL_ENCODED)));
    // …and a bare untrusted value fires at every kind that has no content-level exemption.
    assertFires("sql");
    assertFires("hql");
    assertFires("ldap");
    assertFires("xpath");
    assertFires("xss");
    assertFires("ssrf");
    assertFires("redirect");
    assertFires("template");
    assertFires("deserialization");
  }

  @Test
  void injectionKindsAreExemptOnlyByTheirOwnEncoding() {
    // SQL encoding neutralises sql and hql alike; HTML encoding does not touch a SQL statement.
    assertExempt("sql", TaintTag.SQL_ENCODED);
    assertExempt("hql", TaintTag.SQL_ENCODED);
    assertFires("sql", TaintTag.HTML_ENCODED);
    // A value proven numeric cannot carry an injection payload.
    assertExempt("sql", TaintTag.NUMERIC_LIMITED_CHARS);
    assertExempt("command-execution", TaintTag.NUMERIC_LIMITED_CHARS);
    // HTML encoding is not enough for LDAP (its metacharacters survive it) but LDAP/base64 are.
    assertFires("ldap", TaintTag.HTML_ENCODED);
    assertExempt("ldap", TaintTag.LDAP_ENCODED);
    assertExempt("ldap", TaintTag.BASE64_ENCODED);
  }

  @Test
  void aShellIsNotNeutralisedByHtmlEncoding() {
    // "&amp;" reaches a shell as the literal characters, so a shell sees no effective encoding.
    assertFires("command-execution", TaintTag.HTML_ENCODED);
    assertFires("command-execution", TaintTag.URL_ENCODED);
    assertFires("command-execution", TaintTag.BASE64_ENCODED);
  }

  @Test
  void htmlEncodingDoesNotNeutraliseATraversal() {
    // Dot and slash are not HTML metacharacters; the "../" sequence survives the encoding.
    assertFires("path-traversal", TaintTag.HTML_ENCODED);
    assertFires("path-traversal", TaintTag.URL_ENCODED);
    assertExempt("path-traversal", TaintTag.NUMERIC_LIMITED_CHARS);
  }

  @Test
  void xssIsExemptedByEveryEncodingThatRemovesMarkup() {
    assertExempt("xss", TaintTag.HTML_ENCODED);
    assertExempt("xss", TaintTag.XSS_ENCODED);
    assertExempt("xss", TaintTag.BASE64_ENCODED);
    // URL encoding alone is NOT an exemption: the browser decodes it back to a tag.
    assertFires("xss", TaintTag.URL_ENCODED);
  }

  @Test
  void urlContentKindsExemptBase64ButNotASingleUrlEncoding() {
    // SSRF/redirect parse the value as a URL: base64 mangles it beyond recognition…
    assertExempt("ssrf", TaintTag.BASE64_ENCODED);
    assertExempt("redirect", TaintTag.BASE64_ENCODED);
    // …while a URL-encoded target still resolves to the attacker's URL at the sink.
    assertFires("ssrf", TaintTag.URL_ENCODED);
    assertFires("redirect", TaintTag.URL_ENCODED);
  }

  @Test
  void deserializationHasNoExemptingEncoding() {
    // Any attacker byte in a deserialized stream is the danger; no encoding neutralises that.
    assertFires("deserialization");
    for (TaintTag tag : TaintTag.values()) {
      assertFires("deserialization", tag);
    }
  }

  @Test
  void anUnknownKindHasNoEntryAndTheCallerFallsBackToTaint() {
    // The catalogue keeps the door open for a rule pack to declare a new sink kind.
    org.junit.jupiter.api.Assertions.assertNull(VulnTagTable.defaults().get("not-a-sink-kind"));
  }
}
