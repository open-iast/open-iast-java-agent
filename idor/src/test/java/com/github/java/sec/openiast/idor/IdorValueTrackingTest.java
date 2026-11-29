package com.github.java.sec.openiast.idor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The value-by-value half of IDOR taint: an id parsed into a fresh Integer loses the object
 * identity the base's taint rides on, so the engine must match it by value. That is the point of
 * {@link IdorValueTracker}, and what the bench's {@code /order-parsed} case checks.
 */
class IdorValueTrackingTest {

  @BeforeEach
  void open() {
    Taint.openScope();
    RequestContext.clear();
  }

  @AfterEach
  void close() {
    Taint.closeScope();
    RequestContext.clear();
  }

  @Test
  void aParsedIntIdIsStillReportedWhenItsStringFormWasTainted() {
    final java.util.List<String[]> reported = new java.util.ArrayList<String[]>();
    IdorReporter reporter =
        new IdorReporter() {
          @Override
          public void report(
              String ruleId, String kind, String resourceKey, String identity, String otherIdentity,
              String className, String methodName) {
            reported.add(new String[] {kind, identity});
          }
        };
    ObjectAccessInterceptor check =
        new ObjectAccessInterceptor(
            "order-access",
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)),
            new ResourceRegistry(100, 600_000L),
            reporter);

    // The request id as a String is tainted; the app parses it into a fresh Integer.
    String rawId = new String("1");
    Taint.tag(rawId, "http.parameter:id");
    IdorValueTracker.remember(rawId, "http.parameter:id");
    Integer parsed = Integer.parseInt(rawId);
    // The parsed Integer carries no object taint...
    assertEquals(0, Taint.sources(parsed).size());
    // ...but the engine still sees the attacker data reach the object access.
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {parsed}));
    assertEquals(1, reported.size());
    assertEquals("unsanitised-id", reported.get(0)[0]);
    assertEquals("http.parameter:id", reported.get(0)[1]);
  }

  @Test
  void anAuthorizerClearsTheValueSoTheParsedAccessIsClean() {
    final java.util.List<String[]> reported = new java.util.ArrayList<String[]>();
    IdorReporter reporter =
        new IdorReporter() {
          @Override
          public void report(
              String ruleId, String kind, String resourceKey, String identity, String otherIdentity,
              String className, String methodName) {
            reported.add(new String[] {kind});
          }
        };
    ObjectAccessInterceptor check =
        new ObjectAccessInterceptor(
            "order-access",
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)),
            new ResourceRegistry(100, 600_000L),
            reporter);
    AuthorizerInterceptor authorizer =
        new AuthorizerInterceptor(
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)));

    String rawId = new String("1");
    Taint.tag(rawId, "http.parameter:id");
    IdorValueTracker.remember(rawId, "http.parameter:id");

    // The authorizer validated the raw id; its value is cleared for later access.
    authorizer.before(new MethodInvocation(Object.class, "owns", null, new Object[] {1, rawId}));
    IdorValueTracker.clearValue(rawId);
    Integer parsed = Integer.parseInt(rawId);
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {parsed}));
    assertEquals(0, reported.size(), "a sanitised value does not fire even after a parse");
  }

  @Test
  void aValueNeverInTheTrackerIsNotReported() {
    final java.util.List<String[]> reported = new java.util.ArrayList<String[]>();
    IdorReporter reporter =
        new IdorReporter() {
          @Override
          public void report(
              String ruleId, String kind, String resourceKey, String identity, String otherIdentity,
              String className, String methodName) {
            reported.add(new String[] {kind});
          }
        };
    ObjectAccessInterceptor check =
        new ObjectAccessInterceptor(
            "order-access",
            java.util.Collections.singletonList(com.github.java.sec.openiast.common.TaintPosition.parameter(0)),
            new ResourceRegistry(100, 600_000L),
            reporter);
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {new Integer(999)}));
    assertEquals(0, reported.size());
  }
}
