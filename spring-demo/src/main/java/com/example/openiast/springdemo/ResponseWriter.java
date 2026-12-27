package com.example.openiast.springdemo;

/**
 * The second sink this fixture reaches: attacker text handed back in the response body unchanged.
 *
 * <p>Spring's {@code String} return path never touches a method a rule can name — the framework
 * writes the value into the servlet response itself — so the controller calls this writer
 * explicitly, exactly as a template renderer or a hand-rolled response helper does in a real
 * application. The product's rule names {@code write} as a {@code sensor: true} xss sink, so the
 * base weaves {@code Taint.sink} into this method's own body before it runs.
 *
 * <p>The outbound direction is deliberately direct (no escaping, no encoding): a negative route
 * ({@code /orders/safe-greet}) would have to encode the value, and the encoded copy is what makes
 * such a route a sanitiser rather than a miss.
 */
final class ResponseWriter {

    private ResponseWriter() {}

    /**
     * Reflects {@code text} into the response body. Must stay unencoded: encoding here would turn
     * every caller into a sanitiser and the fixture would never exercise the xss sink.
     */
    static String write(String text) {
        return text;
    }
}
