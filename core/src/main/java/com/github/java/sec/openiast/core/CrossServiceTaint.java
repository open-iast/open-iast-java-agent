package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.InterServiceTaint;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Carries a taint summary across services, on the product's own header.
 *
 * <p><b>Inbound.</b> A servlet entry reads {@link InterServiceTaint#HEADER}; every upstream source
 * label it names is stamped on this request's own parameter/header/cookie values, so a value that
 * arrived tainted upstream is tainted here too, even though this process never saw the attacker.
 * The base's servlet plugin still tags its own {@code http.parameter:*} labels; the upstream labels
 * are added on top, so both a local finding and a cross-service chain point at the origin.
 *
 * <p><b>Outbound.</b> {@link #outboundHeader()} builds the value a caller should send on to the
 * next service: it collects {@code Taint.sources} of every input value this request captured and
 * joins them, so the whole chain's labels travel onward.
 *
 * <p>Both halves are best-effort and never throw: a missing header, a non-servlet request, or a
 * reflective failure just yields "no cross-service taint".
 */
final class CrossServiceTaint {

  /** The request values this thread captured on the way in, so the outbound summary sees them. */
  private static final ThreadLocal<IdentityHashMap<Object, Boolean>> INPUTS =
      new ThreadLocal<IdentityHashMap<Object, Boolean>>();

  /** Whether this request carried an upstream taint summary (its inputs are cross-service tainted). */
  private static final ThreadLocal<Boolean> UPSTREAM = new ThreadLocal<Boolean>();

  private CrossServiceTaint() {}

  /** The request attribute the product writes the outbound summary into, for the app to read. */
  static final String SUMMARY_ATTRIBUTE = "openiast.taint";

  /**
   * On a servlet entry: read the upstream header and, when present, stamp every request input with
   * the upstream source labels. It also registers the inputs and publishes the outbound summary as
   * a request attribute, so the application's own HTTP client can forward it: the app cannot call
   * the product's facade across the plugin class-loader boundary, but it can read a request
   * attribute it already has.
   *
   * @param request the servlet request object (read reflectively)
   */
  static void inbound(Object request) {
    try {
      // A pooled worker reused across requests: drop the previous request's bookkeeping. The
      // servlet entry is one call per request, so this is the natural "new request" point.
      INPUTS.remove();
      UPSTREAM.remove();
      List<String> inputs = collectRequestInputs(request);
      if (inputs.isEmpty()) {
        return;
      }
      String header = readHeader(request, InterServiceTaint.HEADER);
      List<String> upstreamLabels = InterServiceTaint.decode(header);
      if (!upstreamLabels.isEmpty()) {
        UPSTREAM.set(Boolean.TRUE);
        for (String input : inputs) {
          for (String label : upstreamLabels) {
            Taint.tag(input, label);
          }
        }
      }
      // Publish the summary now that the inputs are captured: the base's own parameter labels
      // plus any upstream labels. This is what the app forwards on its outbound calls.
      String summary = InterServiceTaint.encode(allRequestSources());
      if (summary != null) {
        setAttribute(request, SUMMARY_ATTRIBUTE, summary);
      }
    } catch (Throwable ignored) {
      // Cross-service tagging must never fail the request.
    }
  }

  private static void setAttribute(Object request, String name, String value) {
    try {
      for (Method candidate : request.getClass().getMethods()) {
        if (candidate.getName().equals("setAttribute") && candidate.getParameterCount() == 2) {
          candidate.invoke(request, name, value);
          return;
        }
      }
    } catch (Throwable ignored) {
      // not a request shape we can annotate
    }
  }

  /**
   * The header value to forward on an outbound call, or null when this request carries no taint.
   * It summarises every input value this request captured.
   */
  static String outboundHeader() {
    try {
      return InterServiceTaint.encode(allRequestSources());
    } catch (Throwable ignored) {
      return null;
    }
  }

  /** Whether this request came in with an upstream taint summary. */
  static boolean sawUpstream() {
    return Boolean.TRUE.equals(UPSTREAM.get());
  }

  /** Drop this thread's cross-service bookkeeping at the end of a request. */
  static void clearThread() {
    INPUTS.remove();
    UPSTREAM.remove();
  }

  // --- internals ---

  private static Set<String> allRequestSources() {
    Set<String> labels = new java.util.LinkedHashSet<String>();
    IdentityHashMap<Object, Boolean> inputs = INPUTS.get();
    if (inputs != null) {
      for (Object value : inputs.keySet()) {
        for (String label : Taint.sources(value)) {
          // Only the values that are real entry points travel onward: parameters and cookies.
          // Headers such as Host/User-Agent/Accept come from every browser and are not the
          // attacker's lever of choice; forwarding them would fill the summary with noise.
          if (label.startsWith("http.parameter:")
              || label.startsWith("http.cookie:")
              || label.startsWith(com.github.cc11001100.weavergirl.api.taint.Taint.QUERY_LABEL)) {
            labels.add(label);
          }
        }
      }
    }
    return labels;
  }

  /** Reads parameter/header/cookie values and registers them, so the outbound summary sees them. */
  private static List<String> collectRequestInputs(Object request) {
    List<String> values = new ArrayList<String>();
    IdentityHashMap<Object, Boolean> inputs = INPUTS.get();
    if (inputs == null) {
      inputs = new IdentityHashMap<Object, Boolean>();
      INPUTS.set(inputs);
    }
    // Parameters
    Object rawParams = invoke(request, "getParameterMap");
    if (rawParams instanceof Map) {
      for (Object v : ((Map<?, ?>) rawParams).values()) {
        if (v instanceof String[]) {
          for (String item : (String[]) v) {
            register(item, values, inputs);
          }
        } else if (v instanceof String) {
          register((String) v, values, inputs);
        }
      }
    }
    // Headers
    Object names = invoke(request, "getHeaderNames");
    if (names instanceof java.util.Enumeration) {
      java.util.Enumeration<?> e = (java.util.Enumeration<?>) names;
      while (e.hasMoreElements() && values.size() < 4096) {
        String name = String.valueOf(e.nextElement());
        Object value = invoke(request, "getHeader", name);
        if (value instanceof String) {
          register((String) value, values, inputs);
        }
      }
    }
    // Cookies
    Object cookies = invoke(request, "getCookies");
    if (cookies instanceof Object[]) {
      for (Object cookie : (Object[]) cookies) {
        Object value = invoke(cookie, "getValue");
        if (value instanceof String) {
          register((String) value, values, inputs);
        }
      }
    }
    return values;
  }

  private static void register(String value, List<String> values, IdentityHashMap<Object, Boolean> inputs) {
    if (value == null || value.isEmpty()) {
      return;
    }
    values.add(value);
    inputs.put(value, Boolean.TRUE);
  }

  private static String readHeader(Object request, String name) {
    Object value = invoke(request, "getHeader", name);
    return value instanceof String ? (String) value : null;
  }

  private static Object invoke(Object target, String method, Object... args) {
    if (target == null) {
      return null;
    }
    try {
      for (Method candidate : target.getClass().getMethods()) {
        if (candidate.getName().equals(method) && candidate.getParameterCount() == args.length) {
          return candidate.invoke(target, args);
        }
      }
    } catch (Throwable ignored) {
      // fall through: a request shape we do not understand
    }
    return null;
  }
}
