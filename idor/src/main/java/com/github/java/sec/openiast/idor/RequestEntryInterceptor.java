package com.github.java.sec.openiast.idor;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;

/**
 * The servlet-entry hook: at the start of each request it resolves the caller's identity (and
 * starts a fresh per-request context, so a pooled worker does not carry the previous request's
 * identity or authorization flag). The object-access hook then uses that identity to correlate
 * the resource across requests.
 */
public final class RequestEntryInterceptor implements Interceptor {

  private final IdentityResolver.Config config;

  public RequestEntryInterceptor(IdentityResolver.Config config) {
    this.config = config;
  }

  @Override
  public void before(MethodInvocation inv) {
    Object[] arguments = inv.getArguments();
    Object request = arguments != null && arguments.length > 0 ? arguments[0] : null;
    try {
      RequestContext.clear(); // a fresh request on this thread
      RequestContext.begin(request, config);
    } catch (Throwable ignored) {
      // Identity resolution must never fail the request.
    }
  }
}
