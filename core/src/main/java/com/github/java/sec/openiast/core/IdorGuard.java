package com.github.java.sec.openiast.core;

/**
 * Per-request IDOR bookkeeping: whether an authorization check has run on this thread since the
 * request began.
 *
 * <p>Insecure Direct Object Reference is not a taint flow — the id is attacker-supplied by design
 * in any app, and reaching the database with it is normal. The vulnerability is the <em>missing
 * check</em>: an object is fetched or acted on by an id from the request, and nothing in this
 * request proved the caller owns it. A plugin cannot know an ORM's ownership model, but it can
 * observe the shape:
 *
 * <ul>
 *   <li>an {@code AUTHORIZER} rule (a method that checks ownership/permission) sets the flag for
 *       the current request;
 *   <li>an {@code IDOR} rule (an object access by id) fires only when its id argument is a request
 *       parameter <em>and</em> no authorizer has run.
 * </ul>
 *
 * <p>That is a conservative heuristic with a known false-negative: a method that itself checks
 * ownership internally (not via a named authorizer) is not seen. The rule pack names the
 * authorizers for the application's framework, so the operator closes that gap explicitly — the
 * same way the rule pack names sources and sinks.
 */
final class IdorGuard {

  /** Whether an authorizer ran for the current request on this thread. */
  private static final ThreadLocal<Boolean> AUTHORIZED = new ThreadLocal<Boolean>();

  private IdorGuard() {}

  /** Mark the current request as having had an ownership/permission check. */
  static void markAuthorized() {
    AUTHORIZED.set(Boolean.TRUE);
  }

  /** Whether an authorizer has run since the request began. */
  static boolean isAuthorized() {
    return Boolean.TRUE.equals(AUTHORIZED.get());
  }

  /**
   * Reset at a new request. Called from the servlet entry alongside the cross-service rollover,
   * so a pooled worker does not carry an authorization from the previous request.
   */
  static void rollIfNewRequest(boolean newRequest) {
    if (newRequest) {
      AUTHORIZED.remove();
    }
  }

  /** Drop this thread's state (shutdown / test teardown). */
  static void clearThread() {
    AUTHORIZED.remove();
  }
}
