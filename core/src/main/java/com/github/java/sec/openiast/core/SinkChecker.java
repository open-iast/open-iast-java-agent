package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintRange;
import java.util.List;

/**
 * A value-level check for a sink the taint alone cannot judge. Taint says "this came from the
 * request"; a checker says "…and it is actually exploitable here": the path's taint reaches the
 * end of the string (attacker controls the suffix, {@code ../}), the URL's host is attacker data,
 * the redirect target is foreign.
 *
 * <p>This is the product's copy of DongTai's {@code SinkSourceChecker} family
 * ({@code PathTraversalCheck}, {@code SSRFSourceCheck}, {@code UnvalidatedRedirectCheck}): the
 * same idea — a sink type that needs content inspection rather than a taint flag — reduced to
 * the checks the product can run over a plain value.
 */
final class SinkChecker {

  private SinkChecker() {}

  /**
   * Whether {@code value} is exploitable at {@code sinkKind}, on top of it being tainted.
   * Unknown sink kinds get no extra check and are reported whenever tainted.
   */
  static boolean isExploitable(String sinkKind, Object value) {
    if (value == null || !Taint.isTainted(value)) {
      return false;
    }
    if ("path-traversal".equals(sinkKind) || "file-write".equals(sinkKind)) {
      return taintReachesEnd(value);
    }
    if ("ssrf".equals(sinkKind)) {
      return hasAttackerHost(value);
    }
    if ("redirect".equals(sinkKind)) {
      return hasAttackerRedirectTarget(value);
    }
    // Every other kind rests on taint alone.
    return true;
  }

  /**
   * Path traversal needs the attacker to control the <em>end</em> of the path: a {@code ../} in
   * the middle of a longer attacker string still works, but DongTai's rule is the taint slice
   * reaching the suffix, so a value whose tainted slice ends at the last character is the
   * exploitable shape.
   */
  private static boolean taintReachesEnd(Object value) {
    if (!(value instanceof CharSequence)) {
      return true; // an object path: fall back to "tainted is exploitable"
    }
    int length = ((CharSequence) value).length();
    List<TaintRange> ranges = Taint.ranges(value);
    for (TaintRange range : ranges) {
      if (range.getEnd() == length) {
        return true;
      }
    }
    return false;
  }

  /** SSRF: the URL's authority/host carries taint (the attacker picks where to connect). */
  private static boolean hasAttackerHost(Object value) {
    String text = String.valueOf(value);
    java.net.URI uri;
    try {
      uri = new java.net.URI(text);
    } catch (Exception notAUrl) {
      return true; // not a parseable URL: let the caller decide; tainted is the signal we have
    }
    String host = uri.getHost();
    if (host == null) {
      return true;
    }
    // Is the host substring inside a tainted slice of the original value?
    int hostAt = text.indexOf(host);
    if (hostAt < 0) {
      return true;
    }
    for (TaintRange range : Taint.ranges(value)) {
      if (range.getStart() <= hostAt && range.getEnd() >= hostAt + host.length()) {
        return true;
      }
    }
    return false;
  }

  /** Redirect: the target is a URL whose host is attacker data, or a scheme-relative URL. */
  private static boolean hasAttackerRedirectTarget(Object value) {
    String text = String.valueOf(value);
    if (text.startsWith("//") || text.startsWith("http://") || text.startsWith("https://")) {
      // An absolute or scheme-relative target the attacker supplied is the classic open redirect.
      return Taint.isTainted(value);
    }
    // A relative path is a redirect within the site; not an open redirect by itself.
    return false;
  }
}
