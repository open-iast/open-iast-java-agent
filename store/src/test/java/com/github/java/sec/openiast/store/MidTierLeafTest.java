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

/**
 * The length-banded storage: inline (≤16 chars, one packed long), mid leaf (17..1024 chars, a
 * shared interned cell reached through a (length, source) index), and the full cell graph.
 *
 * <p>The mid tier must be invisible to a consumer: a value tagged there expands exactly as a
 * full cell would, and two values of the same length and source share one cell — which is what
 * the pool already did, just without the per-tag candidate allocation the cliff at 17 chars was.
 */
class MidTierLeafTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  private static String text(int len) {
    StringBuilder b = new StringBuilder(len);
    for (int i = 0; i < len; i++) {
      b.append('a');
    }
    return b.toString();
  }

  @Test
  void aMidLengthValueIsTaintedAndExpandsEveryCharacter() {
    String v = new String(text(64));
    Store.tag(v, "param-q");
    assertTrue(Store.isTainted(v), "a 64-char single-source value must be tainted");
    Cell cell = Store.cellOf(v);
    assertNotNull(cell, "the mid tier must hand back a real cell on demand");
    List<Range> rs = Store.rangesOf(cell);
    assertEquals(1, rs.size(), "one source over the whole text: " + rs);
    assertEquals(0, rs.get(0).getStart());
    assertEquals(64, rs.get(0).getEnd(), "the slice covers the WHOLE value, not a shrunk window");
  }

  @Test
  void valuesOfTheSameLengthAndSourceShareOneLeafCell() {
    String a = new String(text(128));
    String b = new String(text(128));
    Store.tag(a, "param-q");
    Store.tag(b, "param-q");
    assertSame(
        Store.cellOf(a),
        Store.cellOf(b),
        "same length + same source is the same leaf; the index must not duplicate it");
  }

  @Test
  void differentSourcesOrLengthsDoNotShareALeaf() {
    String a = new String(text(128));
    String b = new String(text(128));
    Store.tag(a, "param-q");
    Store.tag(b, "param-other");
    org.junit.jupiter.api.Assertions.assertNotSame(
        Store.cellOf(a), Store.cellOf(b), "a different source is a different leaf");

    String longer = new String(text(256));
    Store.tag(longer, "param-q");
    org.junit.jupiter.api.Assertions.assertNotSame(
        Store.cellOf(a), Store.cellOf(longer), "a different length is a different leaf");
  }

  @Test
  void aTextLongerThanTheOldMidCutoffStillTakesTheLeafPath() {
    // 2048 chars is past the original 1024 cutoff. Distinct objects of the same shape must still
    // share one leaf cell and expand over the whole text — the long band is a real shape
    // (read/logged/compared long values), not "always morphed".
    String a = new String(text(2048));
    String b = new String(text(2048));
    Store.tag(a, "param-long");
    Store.tag(b, "param-long");
    assertSame(Store.cellOf(a), Store.cellOf(b), "same shape, 2048 chars: one shared leaf");
    List<Range> rs = Store.rangesOf(Store.cellOf(a));
    assertEquals(1, rs.size(), "one source over the whole 2048 chars: " + rs);
    assertEquals(2048, rs.get(0).getEnd(), "the slice must cover the whole value");
  }

  @Test
  void aSecondSourcePromotesAndUnions() {
    String v = new String(text(64));
    Store.tag(v, "param-a");
    Store.tag(v, "param-b");
    assertTrue(Store.isTainted(v));
    Cell cell = Store.cellOf(v);
    List<Range> rs = Store.rangesOf(cell);
    assertEquals(2, rs.size(), "two sources over the whole text: " + rs);
  }

  @Test
  void aLeafThatIsLaterDeformedGetsItsOwnShape() {
    String base = new String(text(64));
    Store.tag(base, "param-q");
    String derived = new String(base.substring(0, 32));
    Store.append(base, derived, "x", base.length());
    // The derived value has its own cell (it is a deformation, not the leaf), and the base's leaf
    // is untouched: expanding the base still covers its whole 64 characters.
    Cell baseCell = Store.cellOf(base);
    assertEquals(64, baseCell.length);
    assertTrue(Store.isTainted(derived));
  }
}
