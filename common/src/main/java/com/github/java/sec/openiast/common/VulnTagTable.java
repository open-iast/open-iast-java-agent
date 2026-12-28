package com.github.java.sec.openiast.common;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Per-vulnerability tag rules: which tags a value must carry for a sink to fire, and which tags
 * exempt it. This is the product's copy of DongTai's {@code TAINT_TAG_CHECKS}: a vuln type maps to
 * {@code [required, disallowed]} tag arrays, and a sink fires only when the value carries every
 * required tag and none of the disallowed ones.
 *
 * <p>Why tags instead of "is it tainted": the base's taint says a value came from the request; it
 * cannot say that value was HTML-encoded and is therefore safe at a reflected-XSS sink but still
 * dangerous at a SQL sink. Tags express exactly that, and a sanitiser adds an encoded tag instead
 * of clearing the source — so one value can be safe for one sink and unsafe for another.
 *
 * <p>The defaults mirror DongTai's tracked vuln types; a rule pack can override any entry with a
 * {@code tags:} / {@code untags:} pair on the sink rule.
 */
public final class VulnTagTable {

  /** A rule's tags: the ones a value must carry, and the ones that exempt it. */
  public static final class TagCheck {
    private final List<TaintTag> required;
    private final List<TaintTag> disallowed;

    public TagCheck(List<TaintTag> required, List<TaintTag> disallowed) {
      this.required = Collections.unmodifiableList(new ArrayList<TaintTag>(required));
      this.disallowed = Collections.unmodifiableList(new ArrayList<TaintTag>(disallowed));
    }

    public List<TaintTag> required() {
      return required;
    }

    public List<TaintTag> disallowed() {
      return disallowed;
    }

    /**
     * Whether a value with the given tag set passes this vuln rule: every required tag present, no
     * disallowed tag present.
     */
    public boolean fires(java.util.Set<TaintTag> valueTags) {
      for (TaintTag need : required) {
        if (!valueTags.contains(need)) {
          return false;
        }
      }
      for (TaintTag bad : disallowed) {
        if (valueTags.contains(bad)) {
          return false;
        }
      }
      return true;
    }
  }

  private final Map<String, TagCheck> bySinkKind;

  private VulnTagTable(Map<String, TagCheck> bySinkKind) {
    this.bySinkKind = Collections.unmodifiableMap(bySinkKind);
  }

  public static VulnTagTable of(Map<String, TagCheck> map) {
    return new VulnTagTable(map);
  }

  /**
   * The defaults, condensed from DongTai's table. Each encoded kind that neutralises a sink is
   * listed as disallowed. UNTRUSTED is required for every injection/XSS kind.
   */
  public static VulnTagTable defaults() {
    Map<String, TagCheck> map = new LinkedHashMap<String, TagCheck>();
    // DongTai's table shares one "common encodings" list across kinds; this one spells every entry
    // out per kind instead, because the URL-vs-content distinction differs by kind — a shared
    // list hid that ssrf exempts base64 while xss does not, and vice versa for URL encoding.

    // XSS: any encoding that removes the literal "<" makes the tag unparseable at this sink. Base64
    // is included: a value the application base64-encoded is no longer a tag. URL encoding is not
    // enough on its own (%3C decodes back to "<" at the sink, so it stays listed — a URL-encoded
    // payload is still interpreted by the browser that receives it).
    map.put("xss", check(
        asList(TaintTag.UNTRUSTED),
        asList(TaintTag.XSS_ENCODED, TaintTag.HTML_ENCODED, TaintTag.BASE64_ENCODED,
            TaintTag.JSON_ENCODED, TaintTag.NUMERIC_LIMITED_CHARS)));
    map.put("sql", check(
        asList(TaintTag.UNTRUSTED), asList(TaintTag.SQL_ENCODED, TaintTag.NUMERIC_LIMITED_CHARS)));
    map.put("hql", check(
        asList(TaintTag.UNTRUSTED), asList(TaintTag.SQL_ENCODED, TaintTag.NUMERIC_LIMITED_CHARS)));
    // HTML encoding leaves LDAP metacharacters (*)(|) intact, so it does not neutralise LDAP.
    // Only encodings that break the LDAP syntax (LDAP/URL/Base64 re-encoding) count.
    map.put("ldap", check(
        asList(TaintTag.UNTRUSTED),
        asList(TaintTag.LDAP_ENCODED, TaintTag.URL_ENCODED, TaintTag.BASE64_ENCODED)));
    map.put("xpath", check(
        asList(TaintTag.UNTRUSTED), asList(TaintTag.XML_ENCODED, TaintTag.XPATH_ENCODED, TaintTag.NUMERIC_LIMITED_CHARS)));
    // HTML/URL/LDAP/SQL encodings do NOT neutralise a shell: a shell treats "&amp;" as the
    // literal characters & a m p, still attacker-controlled. Only a value proven to be a plain
    // number (NUMERIC_LIMITED_CHARS) is safe to hand to a command.
    map.put("command-execution", check(
        asList(TaintTag.UNTRUSTED), asList(TaintTag.NUMERIC_LIMITED_CHARS)));
    // HTML encoding does not touch "../" (dot and slash are not HTML metacharacters), so it does
    // not neutralise a path traversal. A value proven numeric cannot be "../..", so that stays.
    map.put("path-traversal", check(
        asList(TaintTag.UNTRUSTED), asList(TaintTag.NUMERIC_LIMITED_CHARS)));
    // SSRF and redirect judge the value as a URL: the check parses the value's own text and looks
    // for a scheme/host. Once the value was base64-encoded or re-encoded a second time (%253A),
    // what reaches the sink is no longer a URL the attacker chose — the sink would parse it as
    // garbage or a relative path. These encodings are therefore exempt for a URL-content sink,
    // while a URL-encoded-at-the-sink value (the classic "the browser decodes it") still fires.
    // Template/command/SQL sinks have no such content judge and are left to the per-kind rules.
    map.put("ssrf", check(
        asList(TaintTag.UNTRUSTED),
        asList(TaintTag.XSS_ENCODED, TaintTag.BASE64_ENCODED)));
    map.put("redirect", check(
        asList(TaintTag.UNTRUSTED),
        asList(TaintTag.XSS_ENCODED, TaintTag.HTML_ENCODED, TaintTag.BASE64_ENCODED)));
    // Template: the engine hands the deformed value to a renderer verbatim, so a hex/unicode/base64
    // deformation does not make it parseable as a template directive — but the renderer would
    // still output it, and template injection does not need a directive to be dangerous at the
    // sink the engine records (it is output, not evaluation). Keep template conservative: only
    // encodings that strip every delimiter (URL at the sink is re-decoded; base64 mangles it).
    map.put("template", check(asList(TaintTag.UNTRUSTED), asList(TaintTag.URL_ENCODED, TaintTag.HTML_ENCODED)));
    map.put("deserialization", check(asList(TaintTag.UNTRUSTED), asList()));
    return new VulnTagTable(map);
  }

  private static TagCheck check(List<TaintTag> required, List<TaintTag> disallowed) {
    return new TagCheck(required, disallowed);
  }

  private static List<TaintTag> asList(TaintTag... tags) {
    return Arrays.asList(tags);
  }

  /** The check for a sink kind, or null when there is none (the value's taint alone decides). */
  public TagCheck get(String sinkKind) {
    return bySinkKind.get(sinkKind);
  }

  public Map<String, TagCheck> all() {
    return bySinkKind;
  }

  public VulnTagTable merge(VulnTagTable overrides) {
    Map<String, TagCheck> map = new LinkedHashMap<String, TagCheck>(bySinkKind);
    map.putAll(overrides.bySinkKind);
    return new VulnTagTable(map);
  }
}
