package com.github.java.sec.openiast.idor;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * The IDOR object-access hook: a request-tainted id reaching an object access without having been
 * sanitised is the finding. That is the general taint rule — the id is a taint source, the object
 * access is the sink, and an authorizer is the sanitiser that clears it.
 *
 * <p>Taint is matched two ways, because an id rarely keeps its object identity:
 * <ul>
 *   <li><b>by object</b> — {@code Taint.sources(id)} on the exact object the request handed in;
 *   <li><b>by value</b> — {@link IdorValueTracker}, so an id parsed into a fresh Integer
 *       ({@code Integer.parseInt(rawId)}) is still seen, which the object-identity model misses.
 * </ul>
 * A sanitised id (an authorizer cleared it) is not reported. A cross-identity contradiction is
 * reported as a separate, optional strong signal.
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

      // Primary judgement: still tainted at the sink → un-sanitised → report; carry the real source.
      String source = requestSource(id);

      // Optional stronger signal: same resource, different identity.
      String other = registry.record(resourceKey, identity);

      if (source != null) {
        reporter.report(
            ruleId, "unsanitised-id", resourceKey, source, other, className, inv.getMethodName());
      } else if (other != null && identity != null) {
        reporter.report(
            ruleId, "cross-identity", resourceKey, identity, other, className, inv.getMethodName());
      }
    } catch (Throwable ignored) {
      // An IDOR hook must never fail the call it observes.
    }
  }

  /**
   * The request source of this id, by object identity first, then by value (a parsed/converted id).
   * Null means the id is not request-tainted (never tainted, or sanitised).
   */
  private static String requestSource(Object id) {
    for (String s : Taint.sources(id)) {
      if (s != null && s.startsWith("http.")) {
        return s;
      }
    }
    // The app may have parsed/converted the id into a new object; the value tracker carries it.
    String byValue = IdorValueTracker.sourceOf(id);
    if (byValue != null) {
      // A sanitised id is cleared from the tracker too, so a non-null here means still tainted.
      return byValue;
    }
    return null;
  }

  private Object firstId(MethodInvocation inv) {
    Object[] arguments = inv.getArguments();
    if (arguments == null || arguments.length == 0) {
      return null;
    }
    if (idPositions.isEmpty()) {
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

  private static boolean looksLikeId(Object value) {
    return value instanceof CharSequence
        || value instanceof Number
        || value instanceof java.util.UUID;
  }
}
