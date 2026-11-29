package com.github.java.sec.openiast.idor;

import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;

/**
 * The per-request facts the IDOR engine needs, read off a servlet request reflectively so this
 * module carries no servlet dependency: the identity-bearing headers, cookies and attributes, and
 * nothing else.
 *
 * <p>It also carries a per-thread "did an authorizer run this request" flag, which is the weaker
 * fallback signal for a request whose identity cannot be resolved.
 */
public final class RequestContext {

  private static final ThreadLocal<RequestContext> CURRENT = new ThreadLocal<RequestContext>();

  private String identity;
  private boolean authorized;

  private RequestContext(String identity) {
    this.identity = identity;
  }

  /** The identity for the current request, or null. */
  static String currentIdentity() {
    RequestContext ctx = CURRENT.get();
    return ctx == null ? null : ctx.identity;
  }

  static boolean isAuthorized() {
    RequestContext ctx = CURRENT.get();
    return ctx != null && ctx.authorized;
  }

  static void markAuthorized() {
    RequestContext ctx = CURRENT.get();
    if (ctx != null) {
      ctx.authorized = true;
    }
  }

  /** Resolve the identity and start a fresh per-request context. Called at the servlet entry. */
  static void begin(Object request, IdentityResolver.Config config) {
    IdorValueTracker.clear(); // a fresh request on this thread
    Map<String, String> headers = readHeaders(request);
    Map<String, String> cookies = readCookies(request);
    Map<String, String> attributes = new HashMap<String, String>();
    CURRENT.set(new RequestContext(IdentityResolver.resolve(config, attributes, headers, cookies)));
    seedValueTracker(request);
  }

  /**
   * Remember the string form of every request parameter that the base tainted. The object-access
   * hook then matches an id by value even when the app parsed it into a fresh Integer (the parse
   * loses the object identity the base's taint rides on).
   */
  private static void seedValueTracker(Object request) {
    try {
      java.util.Map<?, ?> params = null;
      Object raw = IdentityResolver.invoke(request, "getParameterMap");
      if (raw instanceof java.util.Map) {
        params = (java.util.Map<?, ?>) raw;
      }
      if (params == null) {
        return;
      }
      for (Object value : params.values()) {
        if (value instanceof String[]) {
          for (String item : (String[]) value) {
            seedOne(item);
          }
        } else if (value instanceof String) {
          seedOne((String) value);
        }
      }
    } catch (Throwable ignored) {
      // seeding is best-effort; the object-identity path still works without it
    }
  }

  private static void seedOne(String value) {
    if (value == null) {
      return;
    }
    for (String source : com.github.cc11001100.weavergirl.api.taint.Taint.sources(value)) {
      if (source != null && source.startsWith("http.")) {
        IdorValueTracker.remember(value, source);
        return;
      }
    }
  }

  static void clear() {
    CURRENT.remove();
    IdorValueTracker.clear();
  }

  /** Test hook: install a request context with a known identity (no servlet needed). */
  static void setIdentityForTest(String identity) {
    RequestContext ctx = new RequestContext(identity);
    CURRENT.set(ctx);
  }

  /**
   * Re-read the identity from the current request object, if the caller still holds one. The
   * servlet entry runs before the app reads its session, so a token-only identity may not be
   * visible until the app's filter sets it; the object-access hook re-resolves when it can.
   */
  static void refreshIdentity(Object request, IdentityResolver.Config config) {
    RequestContext ctx = CURRENT.get();
    if (ctx == null) {
      ctx = new RequestContext(null);
      CURRENT.set(ctx);
    }
    if (ctx.identity == null && request != null) {
      Map<String, String> headers = readHeaders(request);
      Map<String, String> cookies = readCookies(request);
      Map<String, String> attributes = new HashMap<String, String>();
      ctx.identity = IdentityResolver.resolve(config, attributes, headers, cookies);
    }
  }

  static Map<String, String> readHeaders(Object request) {
    Map<String, String> out = new HashMap<String, String>();
    Object names = IdentityResolver.invoke(request, "getHeaderNames");
    if (names instanceof java.util.Enumeration) {
      java.util.Enumeration<?> e = (java.util.Enumeration<?>) names;
      while (e.hasMoreElements()) {
        Object name = e.nextElement();
        if (name == null) {
          continue;
        }
        Object value = IdentityResolver.invoke(request, "getHeader", String.valueOf(name));
        if (value != null) {
          out.put(String.valueOf(name), String.valueOf(value));
        }
      }
    }
    return out;
  }

  static Map<String, String> readCookies(Object request) {
    Map<String, String> out = new HashMap<String, String>();
    Object cookies = IdentityResolver.invoke(request, "getCookies");
    if (cookies instanceof Object[]) {
      for (Object cookie : (Object[]) cookies) {
        Object name = IdentityResolver.invoke(cookie, "getName");
        Object value = IdentityResolver.invoke(cookie, "getValue");
        if (name != null && value != null) {
          out.put(String.valueOf(name), String.valueOf(value));
        }
      }
    }
    return out;
  }

  /** The request object's attribute by name, reflectively. */
  static String attribute(Object request, String name) {
    Object value = IdentityResolver.invoke(request, "getAttribute", name);
    return value == null ? null : String.valueOf(value);
  }

  private RequestContext() {
    this.identity = null;
  }
}
