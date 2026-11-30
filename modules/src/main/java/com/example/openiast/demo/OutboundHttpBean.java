package com.example.openiast.demo;

/**
 * An outbound HTTP call whose URL is built from attacker text. The {@code ssrf} rule names
 * {@link #fetch}; the product's value-level check fires only when the URL's host itself is inside
 * the tainted slice (the attacker picks where the server connects).
 */
public final class OutboundHttpBean {

  private OutboundHttpBean() {}

  public static String fetch(String url) {
    try {
      java.net.HttpURLConnection connection =
          (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
      connection.setConnectTimeout(1500);
      connection.setReadTimeout(1500);
      int code = connection.getResponseCode();
      connection.disconnect();
      return "status " + code;
    } catch (Exception e) {
      return "fetch failed: " + e.getMessage();
    }
  }
}
