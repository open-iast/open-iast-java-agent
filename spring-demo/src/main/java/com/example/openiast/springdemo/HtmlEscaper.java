package com.example.openiast.springdemo;

/**
 * The fixture's sanitiser: encodes the HTML-significant characters so the value can be reflected
 * safely.
 *
 * <p>It exists so the rule pack can point a {@code tag: html-encoded} sanitiser at a real method
 * the fixture calls — the exact shape a correctly-written {@code /safe-greet} route takes. The
 * encoded copy carries the tag instead of the raw source, and the xss sink's tag check exempts it.
 */
final class HtmlEscaper {

    private HtmlEscaper() {}

    /** Encodes the five HTML-significant characters. Must stay a real transformation, not a stub. */
    static String escape(String value) {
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
