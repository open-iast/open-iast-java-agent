package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The upgraded abstraction: tags, logical values, fields/elements, encode/validate. */
class AbstractionUpgradeTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void tagsTravelWithTheValue() {
    String v = "payload";
    Store.tag(v, "q");
    Store.tagValues(v, "untrusted");
    assertTrue(Store.hasTag(v, "untrusted"));
    assertTrue(Store.isTainted(v));
    assertEquals(1, Store.tags(v).size());
  }

  @Test
  void encodeAddsATagAndKeepsTheFlow() {
    String raw = "forbidden";
    Store.tag(raw, "x");
    Store.tagValues(raw, "untrusted");
    String encoded = "&lt;script&gt;";
    Store.encode(raw, encoded, "html-encoded");
    assertTrue(Store.isTainted(encoded), "encoding does not drop the flow");
    assertTrue(Store.hasTag(encoded, "html-encoded"));
    assertTrue(Store.hasTag(encoded, "untrusted"));
    assertEquals("[0," + encoded.length() + ")", ranges(Store.ranges(encoded)));
  }

  @Test
  void validateAddsTheValidatedTag() {
    String id = "123";
    Store.tag(id, "p");
    Store.validate(id, id, "validated");
    assertTrue(Store.hasTag(id, "validated"));
  }

  @Test
  void oneLogicalValueIsSharedAcrossObjects() {
    String a = "same";
    String b = "same";
    Store.tag(a, "q");
    Store.tag(b, "q");
    TaintValue va = Store.valueOf(a, "param:q");
    TaintValue vb = Store.valueOf(b, "param:q");
    assertSame(va, vb, "same source+tag set interns to one logical value");
    assertEquals(1, Store.valuesCount());
  }

  @Test
  void fieldWriteAndReadCarriesTheShape() {
    Object holder = new Object();
    String field = "secret";
    Store.tag(field, "q");
    Store.writeField(holder, "name", Store.cellOf(field));
    Cell read = Store.fieldOf(field, holder, "name");
    assertNotNull(read);
    assertTrue(read.isTainted());
    Store.closeScope();
    Store.openScope();
  }

  @Test
  void elementWriteAndReadCarriesTheShape() {
    Object list = new Object();
    String item = "item-0";
    Store.tag(item, "q");
    Store.writeElement(list, "0", Store.cellOf(item));
    Cell read = Store.elementOf(item, list, "0");
    assertNotNull(read);
    assertTrue(read.isTainted());
  }

  @Test
  void aStructuredCellExpandsItsFields() {
    Object bean = new Object();
    String idField = "42 OR 1=1";
    Store.tag(idField, "q");
    Cell beanCell = Store.writeField(bean, "id", Store.cellOf(idField));
    List<Range> ranges = Store.ranges(bean);
    assertFalse(ranges.isEmpty(), "structured expansion yields the field's slices");
    assertTrue(Store.isTainted(bean));
  }

  private static String ranges(List<Range> rs) {
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }
}
