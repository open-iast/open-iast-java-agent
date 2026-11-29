package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;

/**
 * A servlet entry hook that restores a cross-service taint summary: the base's servlet plugin
 * already opens the taint scope and captures parameter/header/cookie values; this interceptor runs
 * alongside it and, when the incoming request carries the product's taint header, stamps the upstream
 * source labels onto those values. From there the base's propagation carries them into this service.
 *
 * <p>It registers on the same point the base uses — {@code HttpServlet.service} — with a lower
 * priority so the base has opened the scope and captured the inputs before this runs (the base's
 * interceptor reads the request itself; this one only annotates after). It also registers the
 * request's inputs so the outbound summary can forward them.
 */
final class CrossServiceInterceptor implements Interceptor {

  @Override
  public void before(MethodInvocation inv) {
    Object[] arguments = inv.getArguments();
    if (arguments == null) {
      return;
    }
    // HttpServlet.service(ServletRequest, ServletResponse): the request is argument 0.
    Object request = arguments.length > 0 ? arguments[0] : null;
    if (request == null) {
      return;
    }
    try {
      // A servlet entry is one call per request: reset the IDOR authorization flag so a pooled
      // worker does not carry an authorization from the previous request.
      IdorGuard.rollIfNewRequest(true);
      CrossServiceTaint.inbound(request);
    } catch (Throwable ignored) {
      // best-effort; never fail the request
    }
  }
}
