package com.github.java.sec.openiast.idor;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;

/** Records that this request ran an ownership/permission check, for the weaker missing-check signal. */
public final class AuthorizerInterceptor implements Interceptor {

  @Override
  public void before(MethodInvocation inv) {
    RequestContext.markAuthorized();
  }

  @Override
  public void after(MethodInvocation inv) {
    // A check that ran is enough; if it threw, the flow was denied anyway.
    RequestContext.markAuthorized();
  }
}
