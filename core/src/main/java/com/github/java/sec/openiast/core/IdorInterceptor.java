package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * Two interceptors for IDOR: one that records an authorization check, one that reports an object
 * access by a request-supplied id when no check has run.
 *
 * <p>The pair is the IDOR model from {@link IdorGuard}: an {@code AUTHORIZER} rule is trustworthy
 * proof that the caller may act; an {@code IDOR} rule is an object access by an id, and it fires
 * only for an id that came from the request and only when no authorizer has run this request.
 */
final class IdorInterceptor {

  private IdorInterceptor() {}

  /** Records that an authorizer ran. A no-op beyond setting the per-request flag. */
  static final class Authorizer implements Interceptor {
    @Override
    public void before(MethodInvocation inv) {
      IdorGuard.markAuthorized();
    }

    @Override
    public void after(MethodInvocation inv) {
      // A check that ran is enough; whether it said yes or threw is the app's business. A method
      // that throws on denial never reaches after(), but the flow is denied anyway.
      IdorGuard.markAuthorized();
    }
  }

  /**
   * Reports an IDOR when the id argument is a request value and no authorizer ran this request.
   */
  static final class Check implements Interceptor {
    private final String ruleId;
    private final List<TaintPosition> idPositions;

    Check(String ruleId, List<TaintPosition> idPositions) {
      this.ruleId = ruleId;
      this.idPositions = idPositions;
    }

    @Override
    public void before(MethodInvocation inv) {
      try {
        if (IdorGuard.isAuthorized()) {
          return; // the caller was checked this request: a legit access
        }
        Object id = firstRequestId(inv);
        if (id == null) {
          return;
        }
        // Emit through the base sink: the core reporter grades it via the "idor" catalogue entry
        // (ruleId/severity) and the collector's observer writes the JSONL — the same one path every
        // other sink uses.
        com.github.cc11001100.weavergirl.api.taint.Taint.sink("idor", id);
      } catch (Throwable ignored) {
        // An IDOR check must never fail the call it observes.
      }
    }

    private Object firstRequestId(MethodInvocation inv) {
      Object[] arguments = inv.getArguments();
      if (arguments == null) {
        return null;
      }
      if (idPositions.isEmpty()) {
        // No explicit positions: check every argument that looks like a request-sourced id.
        for (Object argument : arguments) {
          if (isRequestId(argument)) {
            return argument;
          }
        }
        return null;
      }
      for (TaintPosition position : idPositions) {
        if (!position.isParameter()) {
          continue;
        }
        int index = position.getParameterIndex();
        if (index >= 0 && index < arguments.length && isRequestId(arguments[index])) {
          return arguments[index];
        }
      }
      return null;
    }

    /** An id from the request: a parameter value (which the base tags with http.parameter:*). */
    private boolean isRequestId(Object value) {
      if (value == null) {
        return false;
      }
      for (String source : Taint.sources(value)) {
        if (source != null && source.startsWith("http.parameter:")) {
          return true;
        }
      }
      return false;
    }

  }
}
