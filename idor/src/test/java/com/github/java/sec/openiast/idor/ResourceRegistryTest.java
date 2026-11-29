package com.github.java.sec.openiast.idor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * The cross-request binding table and the object-access hook: a resource touched by one identity
 * then another is the strong IDOR signal; a clean same-identity repeat is not.
 */
class ResourceRegistryTest {

  @Test
  void sameIdentityTwiceIsNotACrossIdentityAccess() {
    ResourceRegistry registry = new ResourceRegistry(100, 600_000L);
    assertNull(registry.record("OrderDao#findById:7", "session:a"));
    assertNull(registry.record("OrderDao#findById:7", "session:a"));
  }

  @Test
  void aDifferentIdentityOnTheSameResourceIsReported() {
    ResourceRegistry registry = new ResourceRegistry(100, 600_000L);
    assertNull(registry.record("OrderDao#findById:7", "session:a"));
    assertEquals("session:a", registry.record("OrderDao#findById:7", "session:b"));
  }

  @Test
  void anonymousAccessNeverTriggersTheSignal() {
    ResourceRegistry registry = new ResourceRegistry(100, 600_000L);
    assertNull(registry.record("OrderDao#findById:7", null));
    assertNull(registry.record("OrderDao#findById:7", null));
    // An anonymous access proves nothing about ownership, so it is not tracked at all.
    assertEquals(0, registry.size());
  }

  @Test
  void theTableIsBounded() {
    ResourceRegistry registry = new ResourceRegistry(50, 600_000L);
    for (int i = 0; i < 200; i++) {
      registry.record("r:" + i, "session:a");
    }
    assertTrue(registry.size() <= 100, "the table stays bounded: " + registry.size());
  }

  @Test
  void aTaintedIdReachingTheAccessIsReportedAndAnUntaintedOneIsNot() {
    final java.util.List<String[]> reported = new java.util.ArrayList<String[]>();
    IdorReporter reporter =
        new IdorReporter() {
          @Override
          public void report(
              String ruleId, String kind, String resourceKey, String identity, String otherIdentity,
              String className, String methodName) {
            reported.add(new String[] {ruleId, kind, resourceKey, identity, otherIdentity});
          }
        };
    ResourceRegistry registry = new ResourceRegistry(100, 600_000L);
    ObjectAccessInterceptor check =
        new ObjectAccessInterceptor(
            "order-access",
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)),
            registry,
            reporter);

    // A request id: tainted with the base's parameter label → reaches the access un-sanitised.
    String taintedId = new String("7");
    com.github.cc11001100.weavergirl.api.taint.Taint.openScope();
    try {
      com.github.cc11001100.weavergirl.api.taint.Taint.tag(taintedId, "http.parameter:id");
      check.before(invocationWithId(taintedId));
      assertEquals(1, reported.size());
      assertEquals("unsanitised-id", reported.get(0)[1]);
    } finally {
      com.github.cc11001100.weavergirl.api.taint.Taint.closeScope();
    }

    // A locally-computed id (no request taint): nothing to report.
    com.github.cc11001100.weavergirl.api.taint.Taint.openScope();
    try {
      check.before(invocationWithId(new String("8")));
      assertEquals(1, reported.size(), "an untainted id is not an IDOR input");
    } finally {
      com.github.cc11001100.weavergirl.api.taint.Taint.closeScope();
    }
  }

  @Test
  void anAuthorizerSanitisesTheIdSoTheAccessNoLongerFires() {
    final java.util.List<String[]> reported = new java.util.ArrayList<String[]>();
    IdorReporter reporter =
        new IdorReporter() {
          @Override
          public void report(
              String ruleId, String kind, String resourceKey, String identity, String otherIdentity,
              String className, String methodName) {
            reported.add(new String[] {ruleId, kind});
          }
        };
    ResourceRegistry registry = new ResourceRegistry(100, 600_000L);
    ObjectAccessInterceptor check =
        new ObjectAccessInterceptor(
            "order-access",
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)),
            registry,
            reporter);
    AuthorizerInterceptor authorizer =
        new AuthorizerInterceptor(
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)));

    String id = new String("7");
    com.github.cc11001100.weavergirl.api.taint.Taint.openScope();
    try {
      com.github.cc11001100.weavergirl.api.taint.Taint.tag(id, "http.parameter:id");
      // The authorizer runs first and clears the id's taint — the IAST "sanitised" step.
      authorizer.before(invocationWithId(id));
      // Now the same id reaches the object access: clean, so no IDOR.
      check.before(invocationWithId(id));
      assertEquals(0, reported.size(), "a sanitised id does not fire");
    } finally {
      com.github.cc11001100.weavergirl.api.taint.Taint.closeScope();
    }
  }

  private static com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation invocationWithId(
      String id) {
    return new com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation(
        java.lang.Object.class, "findById", null, new Object[] {id});
  }
}
