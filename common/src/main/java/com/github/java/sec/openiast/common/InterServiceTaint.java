package com.github.java.sec.openiast.common;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The header that carries a taint summary across services, and the codec for it.
 *
 * <p>A taint scope is per-process: data that arrived as attacker input in service A is just a
 * String by the time service B receives it over HTTP. For a cross-service flow to stay visible,
 * service A must say, on the wire, "this request carries data that came from these sources", and
 * service B must restore that when it handles the request.
 *
 * <p>The summary is a set of source labels (the base's source strings such as
 * {@code http.parameter:q}), URL-encoded and joined by {@code ;}. It is intentionally a
 * <em>summary</em>, not exact per-value slices: a consuming service cannot know which of its own
 * inputs maps to which upstream source, so it conservatively marks its inputs with every label in
 * the summary. That over-approximates but never loses a flow — the same trade-off DongTai makes
 * with its own inter-service propagation.
 *
 * <p>This is the product's own header, separate from the base's W3C {@code traceparent}/{@code
 * baggage}: the base's baggage is span metadata and is only written when an exporter injects it.
 * A product that wants taint to cross services writes this header itself (see
 * {@code OpenIAST#outboundHeaders()}).
 */
public final class InterServiceTaint {

  /** The request/response header carrying the taint summary. */
  public static final String HEADER = "x-open-iast-taint";

  /** Separator between source labels inside the header value. */
  private static final char SEPARATOR = ';';

  private InterServiceTaint() {}

  /** Encode a set of source labels into a header value; empty/invalid labels are dropped. */
  public static String encode(Set<String> sources) {
    if (sources == null || sources.isEmpty()) {
      return null;
    }
    StringBuilder out = new StringBuilder();
    for (String source : sources) {
      if (source == null || source.isEmpty()) {
        continue;
      }
      if (out.length() > 0) {
        out.append(SEPARATOR);
      }
      out.append(urlEncode(source));
    }
    return out.length() == 0 ? null : out.toString();
  }

  /** Decode a header value back into source labels; a malformed value yields an empty list. */
  public static List<String> decode(String headerValue) {
    List<String> out = new ArrayList<String>();
    if (headerValue == null || headerValue.trim().isEmpty()) {
      return out;
    }
    for (String token : headerValue.split(String.valueOf(SEPARATOR))) {
      String trimmed = token.trim();
      if (trimmed.isEmpty()) {
        continue;
      }
      out.add(urlDecode(trimmed));
    }
    return out;
  }

  /** A copy of {@code labels} with duplicates removed, preserving order. */
  public static Set<String> distinct(List<String> labels) {
    Set<String> set = new LinkedHashSet<String>();
    if (labels != null) {
      for (String label : labels) {
        if (label != null && !label.isEmpty()) {
          set.add(label);
        }
      }
    }
    return set;
  }

  private static String urlEncode(String value) {
    try {
      return URLEncoder.encode(value, "UTF-8");
    } catch (UnsupportedEncodingException impossible) {
      return value;
    }
  }

  private static String urlDecode(String value) {
    try {
      return URLDecoder.decode(value, "UTF-8");
    } catch (UnsupportedEncodingException impossible) {
      return value;
    }
  }
}
