package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The two things an operator must be able to SEE: a folded append loop (memory did not grow with
 * it) and a depth-capped expansion (the report just lost its offsets).
 */
class CapAndFoldStatsTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aFoldedLoopIsCounted() {
    String part = new String("P");
    Store.tag(part, "q");
    String acc = new String("H");
    for (int i = 0; i < 50; i++) {
      String r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    long folded = Store.stats().appendLoopsFolded();
    // Iteration 1 is the plain APPEND (nothing to repeat); 2..50 are the fold's repeat steps, of
    // which the first one MATERIALISES the REPEAT node and the rest merely extend it.
    assertTrue(folded >= 48, "48+ of the 50 appends should fold: " + folded);
    assertTrue(
        Store.stats().repeatedCellsSaved() >= 47,
        "the fold must report the cells it avoided: " + Store.stats().repeatedCellsSaved());
    assertEquals(0, Store.stats().appendLoopsDeclined(), "a clean loop must not report declines");
  }

  @Test
  void aLoopThatBreaksItsShapeIsCountedAsDeclined() {
    // A same-part loop that is interrupted by a DIFFERENT part: the interrupted append still has
    // the old part as its predecessor's b, so the fold is declined for a shape that looked like a
    // loop — the case whose memory grows with the run and must be visible in the stats.
    String part = new String("PP");
    Store.tag(part, "q");
    String other = new String("XX");
    Store.tag(other, "q2");
    String acc = new String("H");
    String r = new String(acc + part);
    Store.append(acc, r, part, acc.length());
    acc = r;
    // Now append the same part twice more (folds), then a different one at the end (declines).
    for (int i = 0; i < 3; i++) {
      r = new String(acc + part);
      Store.append(acc, r, part, acc.length());
      acc = r;
    }
    r = new String(acc + other);
    Store.append(acc, r, other, acc.length());
    acc = r;
    // A chain that looks like a loop but whose previous step appended a DIFFERENT part declines.
    String other2 = new String("YY");
    Store.tag(other2, "q3");
    String r2 = new String(acc + other2);
    Store.append(acc, r2, other2, acc.length());   // previous b is `other2`
    acc = r2;
    String r3 = new String(acc + part);
    Store.append(acc, r3, part, acc.length());     // same part as the RING's older step, not old.b
    assertTrue(
        Store.stats().appendLoopsDeclined() > 0,
        "an append whose predecessor step differs must be reported as declined");
  }

  @Test
  void theDepthCapIsConfigurableAndVisible() {
    assertEquals(4096, Store.expansionDepthCap(), "the default cap");
    assertEquals(512, Store.setExpansionDepthCap(512));
    assertEquals(4096, Store.setExpansionDepthCap(0), "non-positive restores the default");
  }

  @Test
  void anExpansionPastTheCapIsCounted() throws Exception {
    // Build a chain deeper than a deliberately tiny cap, then expand it.
    Store.setExpansionDepthCap(8);
    String part = new String("Z");
    Store.tag(part, "q");
    String acc = new String("S");
    for (int i = 0; i < 40; i++) {
      String r = new String(acc + part);
      // Use subset (not append) so no loop fold applies: the chain stays deep on purpose.
      Store.subset(acc, r, 0, acc.length());
      acc = r;
    }
    List<Range> ranges = Store.rangesOf(Store.cellOf(acc));
    assertTrue(
        Store.stats().depthCapped() > 0,
        "an expansion that hit the cap must be counted, not silent; ranges=" + ranges.size());
  }
}
