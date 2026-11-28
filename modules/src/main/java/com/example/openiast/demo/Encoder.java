package com.example.openiast.demo;

/** A sanitiser the demo's rules can point at: escapes the HTML-significant characters. */
public final class Encoder {

  private Encoder() {}

  public static String escapeHtml(String value) {
    if (value == null) {
      return null;
    }
    return value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;");
  }
}
