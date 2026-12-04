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
    // The encodings that neutralise most injection sinks in DongTai's table.
    List<TaintTag> commonEncodings =
        Arrays.asList(
            TaintTag.BASE64_ENCODED,
            TaintTag.HTML_ENCODED,
            TaintTag.LDAP_ENCODED,
            TaintTag.SQL_ENCODED,
            TaintTag.URL_ENCODED,
            TaintTag.XML_ENCODED,
            TaintTag.XPATH_ENCODED);

    map.put("xss", check(
        asList(TaintTag.UNTRUSTED),
        asList(TaintTag.XSS_ENCODED, TaintTag.HTML_ENCODED, TaintTag.URL_ENCODED,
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
    map.put("ssrf", check(asList(TaintTag.UNTRUSTED), asList(TaintTag.XSS_ENCODED)));
    map.put("redirect", check(asList(TaintTag.UNTRUSTED), asList(TaintTag.XSS_ENCODED, TaintTag.HTML_ENCODED)));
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
