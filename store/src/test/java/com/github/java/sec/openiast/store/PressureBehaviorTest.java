package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Memory-pressure behaviour: a request that outgrows its configured value cap completes instead
 * of failing, and the store never copies the value's content (a big string costs one cell).
 */
class PressureBehaviorTest {

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aRequestPastItsValueCapStillCompletes() {
    Store.openScope();
    Store.setValueCap(5_000);
    for (int i = 0; i < 1_000_000; i++) {
      Store.tag("value-" + i, "http.parameter:q" + (i & 63));
    }
    assertTrue(Store.trackedValues() <= 5_000 + 8,
        "the cap holds at 1M values, was " + Store.trackedValues());
    assertTrue(Store.hasScope(), "the request is still usable at its cap");
  }

  @Test
  void aLargeValueCostsOneCellNotItsContent() {
    Store.openScope();
    StringBuilder b = new StringBuilder(2_000_000);
    for (int i = 0; i < 2_000_000; i++) {
      b.append('x');
    }
    String big = b.toString();
    Store.tag(big, "http.body:blob");
    Cell cell = Store.cellOf(big);
    assertEquals(2_000_000, cell.length, "the cell records the LENGTH");
    assertTrue(Store.graphStats().liveCells() <= 4,
        "a 2 MB string is one shape, not 2 million: live=" + Store.graphStats().liveCells());
  }

  @Test
  void aBeanWithManyFieldsIsOneHolderShape() {
    Store.openScope();
    Object bean = new Object();
    Store.tag(bean, "p");
    for (int i = 0; i < 1000; i++) {
      String fv = "field" + i;
      Store.tag(fv, "p" + (i & 7));
      Store.writeField(bean, "f" + i, Store.cellOf(fv));
    }
    Cell holder = Store.cellOf(bean);
    assertEquals(1000, holder.fields().size(), "every field is addressable");
    assertTrue(Store.graphStats().liveCells() < 100,
        "the holder's fields share the source sets: live=" + Store.graphStats().liveCells());
  }
}
