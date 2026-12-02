package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Query, sub-tree, merge and describe: the functional surface of the graph. */
class QueryAndSubtreeTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aSinkCanReadOnlyTheFieldItCaresAbout() {
    Object bean = new Object();
    String id = "42 OR 1=1";
    String name = "safe";
    Store.tag(id, "q");
    Store.tag(name, "q");
    Store.writeField(bean, "id", Store.cellOf(id));
    Store.writeField(bean, "name", Store.cellOf(name));
    Cell idShape = Store.subtreeField(bean, "id");
    assertNotNull(idShape);
    List<Range> idRanges = Store.rangesOf(idShape);
    assertEquals("[0,9)", render(idRanges), "only the id field's slice");
    assertEquals(2, Store.fieldNames(bean).size());
  }

  @Test
  void aNestedElementIsReachableByKey() {
    Object list = new Object();
    String item = "evil";
    Store.tag(item, "q");
    Store.writeElement(list, "0", Store.cellOf(item));
    Cell el = Store.subtreeElement(list, "0");
    assertNotNull(el);
    assertTrue(el.isTainted());
    assertEquals("[0,4)", render(Store.rangesOf(el)));
  }

  @Test
  void unionCellsCombinesSourcesAndBothTrees() {
    String left = "AA";
    Store.tag(left, "L");
    String right = "BB";
    Store.tag(right, "R");
    String merged = "AABB";
    Store.unionCells(merged, Store.cellOf(left), Store.cellOf(right));
    assertEquals(2, Store.sourceCount(merged));
    assertTrue(Store.hasSourcePrefix(merged, ""));
    List<Range> ranges = Store.ranges(merged);
    assertTrue(render(ranges).contains("[0,2)"), render(ranges));
    assertTrue(render(ranges).contains("[2,4)"), render(ranges));
  }

  @Test
  void describeReportsShapeWithoutExpanding() {
    Object bean = new Object();
    String f = "x";
    Store.tag(f, "q");
    Store.writeField(bean, "fieldA", Store.cellOf(f));
    GraphDescription d = Store.describe(bean);
    assertTrue(d.fields().contains("fieldA"));
    assertTrue(d.depth() >= 1);
  }

  @Test
  void fastQueriesDoNotExpand() {
    String v = "hello";
    Store.tag(v, "http.parameter:q");
    assertTrue(Store.hasSourcePrefix(v, "http.parameter:"), "prefix hit");
    assertFalse(Store.hasSourcePrefix(v, "http.header:"), "prefix miss");
    assertEquals(1, Store.sourceCount(v));
    assertEquals(0, Store.tagCount(v));
    long expansions = Store.stats().expansions();
    Store.hasSourcePrefix(v, "http.parameter:");
    assertEquals(expansions, Store.stats().expansions(), "a query never expands");
  }

  private static String render(List<Range> rs) {
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }
}
