package com.github.java.sec.openiast.idor;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * The IDOR object-access hook. On a rule-named "access an object by id" method it:
 *
 * <ol>
 *   <li>derives a {@code resourceKey} from the method's class, method and the id argument;
 *   <li>looks up the current identity ({@link RequestContext});
 *   <li>records the identity against the resource in {@link ResourceRegistry};
 *   <li>reports <b>cross-identity</b> (a different identity already touched this resource — the
 *       strong signal) or <b>missing-check</b> (no authorizer ran and the identity is unknown —
 *       the weak fallback).
 * </ol>
 *
 * <p>It reports through {@link IdorReporter}, never directly, so a finding lands on the product's
 * one emit path.
 */
public final class ObjectAccessInterceptor implements Interceptor {

  private final String ruleId;
  private final List<TaintPosition> idPositions;
  private final ResourceRegistry registry;
  private final IdorReporter reporter;
  private final boolean reportMissingCheck;

  public ObjectAccessInterceptor(
      String ruleId,
      List<TaintPosition> idPositions,
      ResourceRegistry registry,
      IdorReporter reporter,
      boolean reportMissingCheck) {
    this.ruleId = ruleId;
    this.idPositions = idPositions == null ? java.util.Collections.<TaintPosition>emptyList() : idPositions;
    this.registry = registry;
    this.reporter = reporter;
    this.reportMissingCheck = reportMissingCheck;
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

      // No servlet request on this thread (a scheduled job, a test): still record identity-aware
      // access, but only report when an identity is known — an anonymous access means nothing.
      String other = registry.record(resourceKey, identity);
      if (other != null && identity != null) {
        reporter.report(
            ruleId, "cross-identity", resourceKey, identity, other, className, inv.getMethodName());
        return;
      }
      if (reportMissingCheck && !RequestContext.isAuthorized()) {
        // Weaker signal: the object was reached by an id and nothing proved the caller may access
        // it. Reported only when the rule pack opted in; it is noisy on its own.
        reporter.report(
            ruleId, "missing-check", resourceKey, identity, null, className, inv.getMethodName());
      }
    } catch (Throwable ignored) {
      // An IDOR hook must never fail the call it observes.
    }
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
