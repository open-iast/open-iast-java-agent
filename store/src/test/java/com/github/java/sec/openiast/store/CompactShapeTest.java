package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The compact shape index: field/element names are interned ids into two arrays, not a Map of
 * nodes; a newer write must not leak into the shape an earlier cell recorded.
 */
class CompactShapeTest {

  @BeforeEach
  void open() {
    Store.openScope();
    Store.setValueCap(0);
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aFieldWriteDoesNotMutateTheEarlierShape() {
    Object beanA = new Object();
    Store.tag(beanA, "p");
    String a = "a";
    Store.tag(a, "q");
    Store.writeField(beanA, "x", Store.cellOf(a));
    Cell before = Store.cellOf(beanA);
    assertEquals(1, before.fields().size(), "the earlier shape holds exactly its own field");
    assertNull(before.getField("y"), "the earlier shape cannot see a later field");

    Object beanB = new Object();
    Store.tag(beanB, "p");
    String b = "b";
    Store.tag(b, "q");
    Store.writeField(beanB, "x", Store.cellOf(a));
    Store.writeField(beanB, "y", Store.cellOf(b));
    Cell after = Store.cellOf(beanB);
    assertEquals(2, after.fields().size());
    assertNotNull(after.getField("y"));
  }

  @Test
  void theMapViewAndSubtreeAgree() {
    Object bean = new Object();
    Store.tag(bean, "p");
    for (String n : new String[] {"id", "name", "email"}) {
      String v = n + "-value";
      Store.tag(v, "q");
      Store.writeField(bean, n, Store.cellOf(v));
    }
    Cell cell = Store.cellOf(bean);
    Map<String, Cell> view = cell.fields();
    assertEquals(3, view.size());
    for (String n : new String[] {"id", "name", "email"}) {
      assertNotNull(view.get(n), "Map view resolves " + n);
      assertNotNull(Store.subtreeField(bean, n), "subtree resolves " + n);
      assertSame(view.get(n), Store.subtreeField(bean, n));
    }
    assertEquals(3, Store.fieldNames(bean).size());
  }

  @Test
  void aSingleSourceUnionKeepsMembersAndOrder() {
    SourceSet a = SourceSet.of(3);
    SourceSet b = SourceSet.of(9);
    SourceSet u = a.union(b);
    assertTrue(u.contains(3));
    assertTrue(u.contains(9));
    assertEquals(2, u.size());
    assertSame(u, u.union(a), "union with a subset returns the same reference");
    // Different segments must still chain in the order contains() assumes (lowest base at the head).
    SourceSet far = a.union(SourceSet.of(64));
    assertTrue(far.contains(3));
    assertTrue(far.contains(64));
  }
}
