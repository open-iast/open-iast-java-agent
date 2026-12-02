package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Expansion correctness for every Op kind. Each test builds a real derived value (concatenation,
 * substring, insert, ...), records it with the matching Store op, and asserts the reported slices
 * are exactly the attacker-controlled span — or a whole-value over-approximation for lossy ops.
 */
class OpExpandTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  private static String ranges(List<Range> rs) {
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }

  @Test
  void appendKeepsBothSourcesAtTheirRealOffsets() {
    String old = "SELECT name FROM users WHERE id = ";
    String q = "' OR 1=1";
    Store.tag(old, "base");
    Store.tag(q, "q");
    String full = old + q;
    Store.append(old, full, q, old.length());
    List<Range> rs = Store.ranges(full);
    assertEquals("[0,34)[34,42)", ranges(rs));
    assertTrue(Store.isTainted(full));
  }

  @Test
  void subsetKeepsOnlyTheWindow() {
    String src = "xxxxxxxxpayload";
    Store.tag(src, "p");
    String sub = src.substring(4, 12);
    Store.subset(src, sub, 4, 12);
    assertEquals("[0,8)", ranges(Store.ranges(sub)));
  }

  @Test
  void insertPlacesTheInsertedSourceWhereItLanded() {
    String base = "abcdef";
    Store.tag(base, "p");
    String ins = "XY";
    Store.tag(ins, "q");
    String result = base.substring(0, 2) + ins + base.substring(2);
    Store.insert(base, result, 2, 2, ins);
    String r = ranges(Store.ranges(result));
    assertTrue(r.contains("[2,4)"), r);
  }

  @Test
  void deleteShiftsTheTailLeft() {
    String base = "ABCDEFG";
    Store.tag(base, "p");
    String result = base.substring(0, 2) + base.substring(5);
    Store.delete(base, result, 2, 5);
    // After the delete both survivors share one source; touching spans merge to [0,4).
    assertEquals("[0,4)", ranges(Store.ranges(result)));
  }

  @Test
  void replaceKeepsBothSidesAndTheNewValue() {
    String base = "ABCDEFG";
    Store.tag(base, "p");
    String repl = "xy";
    Store.tag(repl, "q");
    String result = base.substring(0, 2) + repl + base.substring(5);
    Store.replace(base, result, 2, 5, 2, repl);
    String r = ranges(Store.ranges(result));
    assertTrue(r.contains("[0,2)"), r);
    assertTrue(r.contains("[2,4)"), r);
  }

  @Test
  void trimShiftsLeftByTheCutWhitespace() {
    String base = "   payload   ";
    Store.tag(base, "p");
    String trimmed = base.trim();
    Store.trim(base, trimmed, 3, 3);
    assertEquals("[0,7)", ranges(Store.ranges(trimmed)));
  }

  @Test
  void caseChangeKeepsOffsets() {
    String base = "abcdef";
    Store.tag(base, "p");
    String upper = base.toUpperCase();
    Store.caseChange(base, upper);
    assertEquals("[0,6)", ranges(Store.ranges(upper)));
  }

  @Test
  void formatIsWholeValueAndNeverLosesTheSource() {
    String q = "' OR 1=1";
    Store.tag(q, "q");
    String result = "SELECT name FROM users WHERE " + q;
    Store.format(result, q);
    assertEquals("[0," + result.length() + ")", ranges(Store.ranges(result)));
    assertTrue(Store.isTainted(result));
  }

  @Test
  void splitPiecesAllInheritAndAreWhole() {
    String parent = "a,b,c";
    Store.tag(parent, "p");
    Cell[] pieces = Store.splitPieces(parent, new int[] {1, 1, 1});
    assertEquals(3, pieces.length);
    for (Cell piece : pieces) {
      assertTrue(piece.isTainted());
      assertTrue(piece.op.isWholeValue());
    }
  }

  @Test
  void decodeIsWholeValue() {
    String src = "cipher";
    Store.tag(src, "p");
    String decoded = "plaintext";
    Store.decode(src, decoded);
    assertEquals("[0,9)", ranges(Store.ranges(decoded)));
  }

  @Test
  void aLongAppendChainStaysBoundedAndTainted() {
    String q = "X";
    Store.tag(q, "q");
    String acc = "";
    for (int i = 0; i < 300; i++) {
      String next = acc + q;
      Store.append(acc, next, q, acc.length());
      acc = next;
    }
    List<Range> rs = Store.ranges(acc);
    assertTrue(Store.isTainted(acc));
    assertTrue(rs.size() <= TaintGraph.MAX_SLICES, "bounded, was " + rs.size());
    assertEquals(300, acc.length());
  }

  @Test
  void aCleanDerivedValueIsNotTainted() {
    Store.tag("t", "p");
    String clean = "clean-value";
    Store.caseChange(clean, clean);
    assertFalse(Store.isTainted(clean));
    assertTrue(Store.ranges(clean).isEmpty());
  }
}
