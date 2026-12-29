package com.example.openiast.springdemo;

/**
 * The fixture's URL guard: the safe shape an outbound call takes when the caller may choose
 * <em>which path</em> on this service, but never <em>which host</em>.
 *
 * <p>A whitelist over attacker text is the honest guard here: the whole URL the call uses is
 * assembled from a constant base plus a path the request supplied, and the path is rejected
 * unless it is a plain segment list over a fixed alphabet. The host therefore always comes from
 * the constant, which is the property that makes a request value harmless at the {@code ssrf}
 * sink.
 *
 * <p>Why a value guard rather than {@code Taint.untaint}: the path is still attacker text and the
 * concat still carries its taint span. Clearing the taint would also silence a sink this value
 * later reaches for a reason that has nothing to do with the URL — the URL being local is a fact
 * about the host position, not about the string. The product's {@code ssrf} check reads exactly
 * that position, which is why this route is silent without any cleared taint.
 */
final class SafeUrlGuard {

    private SafeUrlGuard() {}

    /** The only authority any guarded call connects to: this fixture itself. */
    private static String base() {
        int port = Integer.parseInt(System.getProperty("demo.port", "18081"));
        return "http://127.0.0.1:" + port;
    }

    /**
     * The URL to fetch for a caller-supplied {@code raw}, or {@code null} when the value names no
     * usable path.
     *
     * <p>The caller's authority, scheme and query are deliberately ignored: only its path
     * survives, after the checks below. A value with no path is answered with the fixture's own
     * ping route, so the "plain" outcome is a real call rather than a rejection.
     */
    static String localUrl(String raw) {
        String path = pathOf(raw);
        if (path == null) {
            return null;
        }
        return base() + path;
    }

    /**
     * The path part of {@code raw}, or {@code null} for a value that is not a plain segment path.
     *
     * <p>A segment path is one or more {@code /name} groups over {@code [A-Za-z0-9_.~-]}, with no
     * empty segment (so no {@code //} and no traversal), at most 64 characters. Anything else —
     * a scheme, an authority, a query, an encoded byte — is refused rather than repaired.
     */
    private static String pathOf(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "/orders/ping";
        }
        String candidate = raw;
        // Drop everything up to the authority when the value is an absolute URL: only its path is
        // used, which is the point (a caller naming another host still reaches this one).
        int scheme = candidate.indexOf("://");
        if (scheme >= 0) {
            int slash = candidate.indexOf('/', scheme + 3);
            candidate = slash < 0 ? "/orders/ping" : candidate.substring(slash);
        }
        // A protocol-relative value ("//host/path") has an authority too.
        if (candidate.startsWith("//")) {
            int slash = candidate.indexOf('/', 2);
            candidate = slash < 0 ? "/orders/ping" : candidate.substring(slash);
        }
        if (candidate.indexOf('?') >= 0) {
            return null;
        }
        if (candidate.length() > 64) {
            return null;
        }
        if (!candidate.matches("(?:/[A-Za-z0-9_.~-]+)+")) {
            return null;
        }
        if (candidate.contains("..")) {
            return null;
        }
        return candidate;
    }
}
