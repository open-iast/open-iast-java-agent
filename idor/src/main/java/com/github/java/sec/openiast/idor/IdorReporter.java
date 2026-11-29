package com.github.java.sec.openiast.idor;

/**
 * How the IDOR engine reports a finding without depending on the core plugin. The core plugin
 * installs an implementation that forwards to the product's one emit path (the base's
 * {@code Taint.sink}), so an IDOR finding lands wherever every other finding lands.
 */
public interface IdorReporter {

  /**
   * Report an IDOR.
   *
   * @param ruleId the idor rule id
   * @param kind {@code "missing-check"} or {@code "cross-identity"}
   * @param resourceKey the resource the request touched
   * @param identity the identity making this request, or null
   * @param otherIdentity the other identity that touched the same resource, or null
   * @param className the object-access method's class
   * @param methodName the object-access method
   */
  void report(
      String ruleId,
      String kind,
      String resourceKey,
      String identity,
      String otherIdentity,
      String className,
      String methodName);
}
