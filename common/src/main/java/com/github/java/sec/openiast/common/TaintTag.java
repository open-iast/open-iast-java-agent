package com.github.java.sec.openiast.common;

/**
 * A label on a value that says what it is or has been through. Unlike the base's taint source
 * label (which names <em>where</em> data came from), a tag names <em>what</em> the value means to a
 * vuln check: {@link #UNTRUSTED} data that was passed through an HTML encoder carries
 * {@link #HTML_ENCODED}, so a reflected-XSS sink that requires {@code untrusted} and forbids
 * {@code html-encoded} will not fire.
 *
 * <p>This is the mechanism HXSecurity DongTai's {@code TaintTag} gives its
 * {@code TAINT_TAG_CHECKS} table: a vuln type is "required tags" plus "disallowed tags", and a sink
 * fires only when the value carries the required tags and none of the disallowed ones. A sanitiser
 * adds an encoded tag instead of simply clearing the source, which is what lets the same value be
 * safe for one sink and dangerous for another.
 *
 * <p>Tags are also written onto taint <em>ranges</em> when the base supports it; here they are kept
 * on a per-value tag store the product owns (the base's {@code Taint} labels the source, not the
 * encoding). See {@link TaintTags#stamp(Object, TaintTag...)}.
 */
public enum TaintTag {
  UNTRUSTED("untrusted"),
  CROSS_SITE("cross-site"),
  XSS_ENCODED("xss-encoded"),
  HTML_ENCODED("html-encoded"),
  URL_ENCODED("url-encoded"),
  BASE64_ENCODED("base64-encoded"),
  JS_ENCODED("js-encoded"),
  JSON_ENCODED("json-encoded"),
  XML_ENCODED("xml-encoded"),
  SQL_ENCODED("sql-encoded"),
  XPATH_ENCODED("xpath-encoded"),
  LDAP_ENCODED("ldap-encoded"),
  OS_ENCODED("os-encoded"),
  CSS_ENCODED("css-encoded"),
  NUMERIC_LIMITED_CHARS("numeric-limited-chars"),
  VALIDATED("validated");

  private final String key;

  TaintTag(String key) {
    this.key = key;
  }

  public String key() {
    return key;
  }

  /** Parses a tag key (e.g. {@code "html-encoded"}), case-insensitively; unknown returns null. */
  public static TaintTag parse(String key) {
    if (key == null) {
      return null;
    }
    String trimmed = key.trim();
    for (TaintTag tag : values()) {
      if (tag.key.equalsIgnoreCase(trimmed) || tag.name().equalsIgnoreCase(trimmed)) {
        return tag;
      }
    }
    return null;
  }
}
