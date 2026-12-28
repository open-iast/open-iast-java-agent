package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.RuleSet;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SinkEntry;
import com.github.java.sec.openiast.common.SourceCatalog;
import com.github.java.sec.openiast.common.SourceEntry;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The value-level checks that need a content judge ({@link SinkChecker}): a tainted value is not
 * automatically exploitable at an XSS, SSRF or redirect sink. These cases pin the boundary the
 * check exists for — attacker text shaped like a payload fires, a value re-encoded into another
 * alphabet (URL/hex/base64/unicode-escape) is silent, and every benign shape that must not be
 * mistaken for an encoding still fires.
 *
 * <p>Each case runs on its own reporter and store. A finding's dedupe key is (trace, rule, source,
 * sink, call site) and every case here reaches the same synthetic call site, so a shared store
 * would fold later cases into the first one.
 */
class SinkContentCheckTest {

  @BeforeEach
  void open() {
    Taint.openScope();
  }

  @AfterEach
  void close() {
    Taint.closeScope();
    TaintTagStore.clearThread();
  }

  /** Runs one tainted value through a sink of {@code sinkKind} and returns the findings it produced. */
  private static int findingsFor(String ruleId, String sinkKind, String value) {
    FindingStore store = new FindingStore();
    FindingReporter reporter =
        new FindingReporter(
            RuleSet.empty(),
            SinkCatalog.defaults(),
            SourceCatalog.of(Collections.<SourceEntry>emptyList()),
            store);
    BaseFindingListener listener = BaseFindingListener.install(reporter);
    try {
      SinkInterceptor sink =
          new SinkInterceptor(
              ruleId,
              sinkKind,
              Collections.<TaintPosition>emptyList(),
              SinkCatalog.defaults().merge(
                  SinkCatalog.of(
                      Collections.singletonList(
                          SinkEntry.builder()
                              .sinkKind(sinkKind)
                              .ruleId(ruleId)
                              .severity(Severity.HIGH)
                              .build()))),
              reporter);
      String tainted = new String(value);
      Taint.tag(tainted, "http.parameter:q");
      sink.after(
          new MethodInvocation(SinkContentCheckTest.class, "call", null, new Object[] {tainted}));
      return store.list().size();
    } finally {
      BaseFindingListener.uninstall(listener);
    }
  }

  private static int xss(String value) {
    return findingsFor("xss", "xss", value);
  }

  @Test
  void xssFiresForRawAndPlainText() {
    // The classic payload and a plain concatenated word both still read as markup once rendered.
    assertEquals(1, xss("<script>alert(1)</script>"));
    assertEquals(1, xss("hello, abc123!"));
    // A URL-encoded payload is still interpreted by the browser that receives it.
    assertEquals(1, xss("%3Cscript%3Ealert(1)%3C/script%3E"));
  }

  @Test
  void xssStaysSilentWhenTheValueIsWhollyAnotherAlphabet() {
    // Hex of a payload, base64 of a payload, a unicode escape: the sink receives no tag to parse.
    assertEquals(0, xss("4f3a2b"), "an even hex run with a digit is an encoded shape");
    assertEquals(0, xss("abc123"), "an even hex run is an encoded shape even without a digit");
    assertEquals(0, xss("PHNjcmlwdD4="), "base64 with padding is an encoded shape");
    assertEquals(0, xss("\\u003c\\u003e"), "a value that is wholly unicode escapes is an encoded shape");
  }

  @Test
  void aWordThatLooksLikeHexIsNotTheSameAsAnEncoding() {
    // "RED" is a valid hex spelling, but no digit and an odd length: an enum name, not an encoding.
    assertEquals(1, xss("RED"));
    // Three hex characters with a digit: an odd length cannot be a hex byte run.
    assertEquals(1, xss("3a1"));
    // A short base64-looking group is attacker text beside a name, not an encoded payload.
    assertEquals(1, xss("abc/ONLY"));
  }

  @Test
  void ssrfFiresWhenTheUrlCarriesTheTaint() {
    assertEquals(1, findingsFor("ssrf", "ssrf", "http://169.254.169.254/"));
    // A scheme-relative target is an absolute URL the attacker chose.
    assertEquals(1, findingsFor("ssrf", "ssrf", "//evil.example"));
    // No host selected by a URL parser: the long-standing "tainted is the signal" answer fires.
    assertEquals(1, findingsFor("ssrf", "ssrf", "hello"));
  }

  @Test
  void ssrfStaysSilentForAReEncodedUrl() {
    assertEquals(0, findingsFor("ssrf", "ssrf", "http%253A%252F%252Fevil.example%252Fx"), "a doubly encoded URL");
    assertEquals(0, findingsFor("ssrf", "ssrf", "4f3a2b"), "a hex string selects no host");
  }

  @Test
  void redirectFiresOnlyForAnAbsoluteTarget() {
    assertEquals(1, findingsFor("open-redirect", "redirect", "http://evil.example"));
    assertEquals(1, findingsFor("open-redirect", "redirect", "//evil.example"));
    assertEquals(1, findingsFor("open-redirect", "redirect", "prefix-http://evil.example"));
    // A relative path cannot leave the site, so taint alone is not an open redirect.
    assertEquals(0, findingsFor("open-redirect", "redirect", "/local/page"));
    assertEquals(0, findingsFor("open-redirect", "redirect", "local/page"));
  }

  @Test
  void theEncodedShapeTestNeverSilencesAPathTraversal() {
    // "../" is punctuation, not an alphabet: no encoding heuristic may make it silent.
    assertEquals(1, findingsFor("path-traversal", "path-traversal", "../../../etc/passwd"));
    assertEquals(1, findingsFor("path-traversal", "path-traversal", "/etc/passwd"));
  }

  /**
   * The product sink's kind decides the content judge: the same hex string is silent at an XSS
   * sink and still reported at a SQL sink, which has no content judge. The check is per-kind,
   * never a global "this value is safe".
   */
  @Test
  void theContentCheckIsPerSinkKind() {
    assertEquals(0, xss("4f3a2b"));
    assertEquals(1, findingsFor("sql-injection", "sql", "4f3a2b"));
  }
}
