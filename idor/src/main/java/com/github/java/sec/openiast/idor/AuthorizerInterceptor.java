package com.github.java.sec.openiast.idor;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * The IDOR <em>sanitiser</em>. In IAST terms IDOR is exactly a taint flow: the id arrives from the
 * request (tainted), and it is dangerous when it reaches an object access <em>without having been
 * sanitised</em> along the way. An ownership/permission check is that sanitiser: once
 * {@code checkOwner(id)} has run, the id is safe to use.
 *
 * <p>So this interceptor does what the base's sanitiser does — it clears the taint mark on the id
 * argument(s) — but for IDOR specifically. After it runs, the same id value reaching an
 * {@link ObjectAccessInterceptor} is no longer tainted, and the access is not reported. Before it
 * runs (or when the rule pack names no authorizer for a check the app does), the id stays tainted
 * and the access fires.
 *
 * <p>This is the whole IDOR judgement reduced to the general taint rule: <b>a request taint that
 * reaches a sink un-sanitised is the vulnerability</b>. Identity-resource correlation
 * ({@link ResourceRegistry}) is a separate, optional strong signal kept alongside it.
 */
public final class AuthorizerInterceptor implements Interceptor {

  private final List<TaintPosition> idPositions;

  public AuthorizerInterceptor(List<TaintPosition> idPositions) {
    this.idPositions = idPositions == null ? java.util.Collections.<TaintPosition>emptyList() : idPositions;
  }

  @Override
  public void before(MethodInvocation inv) {
    sanitise(inv);
  }

  @Override
  public void after(MethodInvocation inv) {
    // A check that ran is enough; whether it threw denial is the app's business.
    sanitise(inv);
  }

  /** Clear the taint on the id argument(s), so a later object access sees a clean id. */
  private void sanitise(MethodInvocation inv) {
    try {
      Object[] arguments = inv.getArguments();
      if (arguments == null || arguments.length == 0) {
        return;
      }
      if (idPositions.isEmpty()) {
        // No explicit position: the check validated the id-shaped arguments it was given.
        for (Object argument : arguments) {
          if (argument instanceof CharSequence || argument instanceof Number) {
            Taint.untaint(argument);
            IdorValueTracker.clearValue(argument);
          }
        }
        return;
      }
      for (TaintPosition position : idPositions) {
        if (!position.isParameter()) {
          continue;
        }
        int index = position.getParameterIndex();
        if (index >= 0 && index < arguments.length && arguments[index] != null) {
          Taint.untaint(arguments[index]);
          IdorValueTracker.clearValue(arguments[index]);
        }
      }
    } catch (Throwable ignored) {
      // A sanitiser must never fail the call it observes.
    }
  }
}
