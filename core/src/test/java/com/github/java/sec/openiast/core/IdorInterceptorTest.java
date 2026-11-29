package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RuleMatcher;
import com.github.java.sec.openiast.common.TaintPosition;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * IDOR is a missing-check model, not a taint flow: an object access by a request id fires only when
 * no authorizer ran this request. These cases lock that in.
 */
class IdorInterceptorTest {

  private FindingStore store;
  private FindingReporter reporter;
  private BaseFindingListener listener;

  @BeforeEach
  void open() {
    Taint.openScope();
    store = new FindingStore();
    reporter = new FindingReporter(
        com.github.java.sec.openiast.common.RuleSet.empty(),
        com.github.java.sec.openiast.common.SinkCatalog.defaults(),
        com.github.java.sec.openiast.common.SourceCatalog.of(java.util.Collections
            .<com.github.java.sec.openiast.common.SourceEntry>emptyList()),
        store);
    IdorReporterHolder.set(reporter);
    com.github.java.sec.openiast.core.BaseFindingListener l = BaseFindingListener.install(reporter);
    this.listener = l;
    IdorGuard.rollIfNewRequest(true);
  }

  @AfterEach
  void close() {
    Taint.closeScope();
    if (listener != null) { BaseFindingListener.uninstall(listener); listener = null; }
    IdorGuard.clearThread();
    IdorReporterHolder.set(null);
  }

  private static Rule idorRule() {
    return Rule.builder()
        .id("order-access")
        .kind(RuleKind.IDOR)
        .matcher(RuleMatcher.builder().className("a.OrderDao").methodName("findById").build())
        .positions(TaintPosition.parameter(0))
        .build();
  }

  /** A request-parameter id: tainted with the base's parameter label. */
  private static String requestId() {
    String id = new String("42");
    Taint.tag(id, "http.parameter:id");
    return id;
  }

  @Test
  void aRequestIdAtAnObjectAccessWithNoCheckFires() {
    IdorInterceptor.Check check =
        new IdorInterceptor.Check("order-access", java.util.Collections.singletonList(TaintPosition.parameter(0)));
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {requestId()}));
    assertEquals(1, store.list().size());
    assertEquals("idor", store.list().get(0).getSinkKind());
    assertEquals("http.parameter:id", store.list().get(0).getSource());
  }

  @Test
  void anAuthorizerEarlierInTheRequestSuppressesTheFinding() {
    IdorInterceptor.Authorizer authorizer = new IdorInterceptor.Authorizer();
    authorizer.before(new MethodInvocation(Object.class, "checkOwner", null, new Object[0]));

    IdorInterceptor.Check check =
        new IdorInterceptor.Check("order-access", java.util.Collections.singletonList(TaintPosition.parameter(0)));
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {requestId()}));
    assertEquals(0, store.list().size(), "an authorization check earlier in the request exempts it");
  }

  @Test
  void aNonRequestIdDoesNotFire() {
    IdorInterceptor.Check check =
        new IdorInterceptor.Check("order-access", java.util.Collections.singletonList(TaintPosition.parameter(0)));
    // A locally-computed id (not from the request) is not an IDOR input.
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {"computed-id"}));
    assertEquals(0, store.list().size());
  }

  @Test
  void aNewRequestResetsTheAuthorization() {
    IdorInterceptor.Authorizer authorizer = new IdorInterceptor.Authorizer();
    authorizer.before(new MethodInvocation(Object.class, "checkOwner", null, new Object[0]));
    assertTrue(IdorGuard.isAuthorized());
    // The next servlet request rolls the flag; an access then fires again.
    IdorGuard.rollIfNewRequest(true);
    IdorInterceptor.Check check =
        new IdorInterceptor.Check("order-access", java.util.Collections.singletonList(TaintPosition.parameter(0)));
    check.before(new MethodInvocation(Object.class, "findById", null, new Object[] {requestId()}));
    assertEquals(1, store.list().size());
  }
}
