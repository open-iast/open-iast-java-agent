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
      return hasTraversalInTaint(value);
    }
    if ("ssrf".equals(sinkKind)) {
      return hasAttackerHost(value);
    }
    if ("redirect".equals(sinkKind)) {
      return hasAttackerRedirectTarget(value);
    }
    return true;
  }


  /**
   * Whether the sink's judgement comes from the value as a whole. When it does, the product reports
   * one merged finding for the value instead of one per tainted slice: the base fires a finding per
   * slice, and a long statement assembled from many request values would otherwise flood the report
   * with near-identical lines. The content-check kinds (path/redirect/SSRF) say which span matters,
   * so they keep the engine's per-slice detail.
   */
  static boolean judgesWholeValue(String sinkKind) {
    return !"path-traversal".equals(sinkKind)
        && !"file-write".equals(sinkKind)
        && !"ssrf".equals(sinkKind)
        && !"redirect".equals(sinkKind);
  }

  /**
   * Path traversal is exploitable only when the traversal itself is attacker data: a {@code ../}
   * (or {@code ..\}) sequence inside a tainted slice, or an absolute path whose leading {@code /}
   * is tainted. Taint that merely reaches the end of a benign name ({@code hello.txt}) does not
   * make the path escape its directory, so it must not report.
   */
  private static boolean hasTraversalInTaint(Object value) {
    if (!(value instanceof CharSequence)) {
      return true; // an object path: fall back to "tainted is exploitable"
    }
    String text = ((CharSequence) value).toString();
    List<TaintRange> ranges = Taint.ranges(value);

    // An absolute path supplied by the attacker escapes a relative base outright.
    if (text.startsWith("/") && coversTaint(ranges, 0, 1)) {
      return true;
    }
    // A traversal sequence only matters where the attacker controls it.
    int at = 0;
    while (true) {
      int slash = text.indexOf("..", at);
      if (slash < 0) {
        return false;
      }
      boolean sequence = slash + 2 < text.length()
          && (text.charAt(slash + 2) == '/' || text.charAt(slash + 2) == '\\');
      if (sequence && coversTaint(ranges, slash, slash + 3)) {
        return true;
      }
      at = slash + 1;
    }
  }

  /** Whether some taint range overlaps {@code [from, to)}. */
  private static boolean coversTaint(List<TaintRange> ranges, int from, int to) {
    for (TaintRange range : ranges) {
      if (range.getStart() < to && range.getEnd() > from) {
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
    // An absolute or scheme-relative target the attacker supplied is the classic open redirect.
    // The URL need not start the value: a template/prefix may precede it ("a" + attackerUrl), and
    // the attacker still controls where the redirect goes. So look for the scheme inside a tainted
    // slice rather than requiring it at index 0.
    List<TaintRange> ranges = Taint.ranges(value);
    for (String prefix : new String[] {"http://", "https://", "//"}) {
      int at = text.indexOf(prefix);
      if (at >= 0 && coversTaint(ranges, at, at + prefix.length())) {
        return true;
      }
    }
    // A value whose whole text is the attacker-supplied absolute URL (no clean prefix).
    if (text.startsWith("//") || text.startsWith("http://") || text.startsWith("https://")) {
      return Taint.isTainted(value);
    }
    return false;
  }
}
