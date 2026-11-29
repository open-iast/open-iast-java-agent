package com.github.java.sec.openiast.idor;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * The IDOR object-access hook, judged the IAST way: <b>a request-tainted id reaching an object
 * access without having been sanitised is the finding</b>. That is the general taint rule — the
 * id is a taint source (it came from the request), the object access is the sink, and an
 * authorizer ({@link AuthorizerInterceptor}) is the sanitiser that clears the mark.
 *
 * <p>So the primary judgement is: is the id argument still tainted here?
 * <ul>
 *   <li>yes → it reached the object access un-sanitised → report <b>unsanitised-id</b>;
 *   <li>no → an authorizer cleared it (or it never came from the request) → nothing to report.
 * </ul>
 *
 * <p>On top of that primary rule it keeps the optional stronger signal from
 * {@link ResourceRegistry}: the same resource touched by a different identity is a cross-identity
 * contradiction even if the id was sanitised (the check passed but the binding says otherwise).
 */
public final class ObjectAccessInterceptor implements Interceptor {

  private final String ruleId;
  private final List<TaintPosition> idPositions;
  private final ResourceRegistry registry;
  private final IdorReporter reporter;

  public ObjectAccessInterceptor(
      String ruleId,
      List<TaintPosition> idPositions,
      ResourceRegistry registry,
      IdorReporter reporter) {
    this.ruleId = ruleId;
    this.idPositions = idPositions == null ? java.util.Collections.<TaintPosition>emptyList() : idPositions;
    this.registry = registry;
    this.reporter = reporter;
  }

  @Override
  public void before(MethodInvocation inv) {
    try {
      Object id = firstId(inv);
      if (id == null) {
        return;
      }
      String className = inv.getTargetClass() == null ? "?" : inv.getTargetClass().getName();
      String resourceKey = className + "#" + inv.getMethodName() + ":" + id;
      String identity = RequestContext.currentIdentity();

      // Primary IAST judgement: a request id that still carries taint reached the object access,
      // i.e. it was never sanitised by an authorizer along the way.
      boolean unsanitised = isRequestTaint(id);

      // Optional stronger signal: the same resource touched by a different identity.
      String other = registry.record(resourceKey, identity);

      if (unsanitised) {
        reporter.report(
            ruleId, "unsanitised-id", resourceKey, identity, other, className, inv.getMethodName());
        return;
      }
      if (other != null && identity != null) {
        // The id was sanitised, yet two identities touched the same object: the authorizer's answer
        // contradicts the binding, which is itself an authorization hole.
        reporter.report(
            ruleId, "cross-identity", resourceKey, identity, other, className, inv.getMethodName());
      }
    } catch (Throwable ignored) {
      // An IDOR hook must never fail the call it observes.
    }
  }

  /** Whether this id still carries taint: a request value that no authorizer has cleared. */
  private static boolean isRequestTaint(Object id) {
    for (String source : Taint.sources(id)) {
      if (source != null && source.startsWith("http.")) {
        return true;
      }
    }
    return false;
  }

  private Object firstId(MethodInvocation inv) {
    Object[] arguments = inv.getArguments();
    if (arguments == null || arguments.length == 0) {
      return null;
    }
    if (idPositions.isEmpty()) {
      // No explicit position: the first non-null argument that looks like an object id.
      for (Object argument : arguments) {
        if (argument != null && looksLikeId(argument)) {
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
      if (index >= 0 && index < arguments.length) {
        return arguments[index];
      }
    }
    return null;
  }

  /** An id is a scalar (number, string id-like); we do not guess further than that. */
  private static boolean looksLikeId(Object value) {
    return value instanceof CharSequence
        || value instanceof Number
        || value instanceof java.util.UUID;
  }
}
