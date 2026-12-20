package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * The store's scope lifecycle: a request's shapes are released when its scope closes, and the
 * next request on the same (pooled) thread starts from nothing.
 */
class ScopeLifecycleTest {

  @Test
  void closeReleasesTheRequestAndTheNextOneStartsEmpty() {
    Store.openScope();
    for (int i = 0; i < 50000; i++) {
      Store.tag("p" + i, "http.parameter:q" + (i & 31));
    }
    assertEquals(50000, Store.trackedValues());
    Store.releaseScopeRoots();
    Store.closeScope();
    assertFalse(Store.hasScope());

    Store.openScope();
    assertFalse(Store.isTainted("p0"), "a pooled thread must not carry the previous request");
    assertEquals(0, Store.trackedValues());
    Store.closeScope();
  }

  @Test
  void closeEmptiesThePoolItself() {
    Store.openScope();
    String q = "q";
    Store.tag(q, "p");
    Store.append("", q + "!", q, 0);
    Store.ranges(q + "!");
    Store.closeScope();
    // The pool/table/cache are cleared by closeScope, so a long-lived worker holds no shapes.
    assertEquals(0, Store.aliveCells());
  }
}
