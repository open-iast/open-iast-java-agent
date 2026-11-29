package com.github.java.sec.openiast.idor;

import java.lang.reflect.Method;
import java.util.Map;

/**
 * Works out <em>who</em> is making the current request. Every IDOR judgement needs it: the whole
 * point is that user A touched a resource that user B had touched first.
 *
 * <p>The identity is read from the places a servlet app actually carries it: an
 * {@code Authorization} header (the raw token, or its fingerprint), a configurable session cookie,
 * an {@code X-User-Id} header, or an attribute the application set on the request. This class only
 * needs a plain {@code Map} of the request's headers/cookies/attributes — {@link RequestContext}
 * builds it from the servlet request reflectively.
 *
 * <p>A request with no identity yields {@code null}: the engine then falls back to the weaker
 * "no authorization check" signal rather than refusing to judge.
 */
public final class IdentityResolver {

  /** Where to look, in order. An operator sets these to match the application's session scheme. */
  public static final class Config {
    private String cookieName = "JSESSIONID";
    private String headerName = "X-User-Id";
    private boolean useAuthorization = true;
    /** Optional request attribute the app itself sets to the user id (checked last). */
    private String attributeName = "openiast.user-id";

    public Config setCookieName(String cookieName) {
      this.cookieName = cookieName;
      return this;
    }

    public Config setHeaderName(String headerName) {
      this.headerName = headerName;
      return this;
    }

    public Config useAuthorization(boolean use) {
      this.useAuthorization = use;
      return this;
    }

    public Config setAttributeName(String attributeName) {
      this.attributeName = attributeName;
      return this;
    }

    String cookieName() {
      return cookieName;
    }

    String headerName() {
      return headerName;
    }

    boolean useAuthorization() {
      return useAuthorization;
    }

    String attributeName() {
      return attributeName;
    }
  }

  private IdentityResolver() {}

  /**
   * The request's identity, or null when none can be found. Lookup order: the app's own attribute,
   * the app's user-id header, a configured session cookie, then the Authorization token.
   */
  public static String resolve(Config config, Map<String, String> attributes, Map<String, String> headers,
      Map<String, String> cookies) {
    if (config == null) {
      config = new Config();
    }
    // 1. A request attribute the application set (most authoritative: the app decided).
    String fromAttribute = valueOf(attributes, config.attributeName());
    if (fromAttribute != null) {
      return "attr:" + fromAttribute;
    }
    // 2. An explicit user-id header.
    String fromHeader = valueOfCI(headers, config.headerName());
    if (fromHeader != null) {
      return "header:" + fromHeader;
    }
    // 3. A session cookie: the cookie value identifies the session, hence the user.
    String fromCookie = valueOfCI(cookies, config.cookieName());
    if (fromCookie != null) {
      return "session:" + fromCookie;
    }
    // 4. The Authorization token, fingerprinted (we do not want the raw bearer in a finding).
    if (config.useAuthorization()) {
      String auth = valueOfCI(headers, "Authorization");
      if (auth != null && !auth.isEmpty()) {
        return "token:" + fingerprint(auth);
      }
    }
    return null;
  }

  /** A short, stable fingerprint of a token so the finding never carries the raw credential. */
  static String fingerprint(String token) {
    int hash = token.hashCode();
    // Keep it short and non-reversible; this only has to distinguish identities, not identify one.
    return Integer.toHexString(hash) + "-" + token.length();
  }

  private static String valueOf(Map<String, String> map, String key) {
    if (map == null || key == null) {
      return null;
    }
    String value = map.get(key);
    return value == null || value.isEmpty() ? null : value;
  }

  private static String valueOfCI(Map<String, String> map, String key) {
    if (map == null || key == null) {
      return null;
    }
    String direct = map.get(key);
    if (direct != null && !direct.isEmpty()) {
      return direct;
    }
    for (Map.Entry<String, String> entry : map.entrySet()) {
      if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(key)
          && entry.getValue() != null && !entry.getValue().isEmpty()) {
        return entry.getValue();
      }
    }
    return null;
  }

  // Kept so a future tag-enricher can reflect over the request without duplicating lookup code.
  static Object invoke(Object target, String method, Object... args) {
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
      return null;
    }
    return null;
  }
}
