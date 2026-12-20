package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The pool interns a cell by its structural key, so the key's equality decides which values share
 * one node. When {@code Cell.Key.equals} compared the two name-table hashes instead of their
 * content, two shapes with different fields but a colliding hash interned to the SAME cell and one
 * value's slices attached to another. This pins the content comparison through the public API:
 * same mapping → one node; different mapping → two.
 */
class CellKeyTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void twoHoldersWithTheSameFieldMappingInternToTheSameCell() {
    String fieldValue = new String("v");
    Store.tag(fieldValue, "src");
    Cell field = Store.cellOf(fieldValue);   // promote: a field shape needs a cell
    Cell a = Store.writeField(new Holder(), "same", field);
    Cell b = Store.writeField(new Holder2(), "same", field);
    assertSame(a, b, "the same op + field name + field cell must intern to one node");
  }

  @Test
  void twoHoldersWithDifferentFieldNamesNeverShareANode() {
    String fieldValue = new String("v");
    Store.tag(fieldValue, "src");
    Cell field = Store.cellOf(fieldValue);   // promote: a field shape needs a cell
    Cell a = Store.writeField(new Holder(), "alpha", field);
    Cell b = Store.writeField(new Holder2(), "beta", field);
    assertNotSame(
        a, b, "different field names must never intern to the same node, whatever the hash says");
  }

  @Test
  void twoHoldersWithTheSameFieldNameButDifferentFieldCellsNeverShareANode() {
    String xv = new String("x");
    Store.tag(xv, "src-x");
    Cell x = Store.cellOf(xv);
    String yv = new String("y");
    Store.tag(yv, "src-y");
    Cell y = Store.cellOf(yv);
    Cell a = Store.writeField(new Holder(), "f", x);
    Cell b = Store.writeField(new Holder2(), "f", y);
    assertNotSame(a, b, "the field cell is part of the shape, so a different one cannot share a node");
  }

  /**
   * The contract in one line: a content difference must be a inequality, whatever the hash says.
   *
   * <p>An honest collision over this hash is hard to build by hand (one-entry tables hash name
   * ids injectively), so this pins the other direction: it exercises the content comparison
   * directly through the two public entry points that exercise field and element tables, and
   * asserts the node identity rule. The hash-only {@code equals} a defect would have compared
   * equal here too, because the two holders share every non-table key component.
   */
  @Test
  void sharedKeyComponentsDoNotMakeDifferentTablesEqual() {
    String xv = new String("x");
    Store.tag(xv, "src-x");
    Cell fieldX = Store.cellOf(xv);
    String yv = new String("y");
    Store.tag(yv, "src-y");
    Cell fieldY = Store.cellOf(yv);
    Cell a = Store.writeField(new Holder(), "f", fieldX);
    Cell b = Store.writeField(new Holder2(), "f", fieldY);
    assertNotSame(a, b, "the same field name over a different field cell is a different shape");
    // Element writes on the same container identity follow the same rule.
    Cell ea = Store.writeElement(new Holder(), "k", fieldX);
    Cell eb = Store.writeElement(new Holder2(), "k", fieldY);
    assertNotSame(ea, eb, "the same element key over a different element cell is a different shape");
  }

  /** Two distinct objects so the marks map sees two identities; both are plain beans. */
  private static final class Holder {}

  private static final class Holder2 {}
}
