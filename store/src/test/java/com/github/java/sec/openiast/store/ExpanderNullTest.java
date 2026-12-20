package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A null cell means "no shape", so expanding it is "no slices" — not a crash.
 *
 * <p>{@code Store.rangesOf(Store.cellOf(unmarked))} is a legitimate call: {@code cellOf} answers
 * null for a value the store never marked, and a product's sink path reaches it directly. Before
 * the guard, {@code Expander.expandGuarded} dereferenced {@code cell.length} and threw
 * {@link NullPointerException} — found by the graph-store JMH run, not by a unit test.
 */
class ExpanderNullTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void expandingANullCellIsAnEmptySliceList() {
    List<Range> ranges = Store.rangesOf(null);
    assertNotNull(ranges, "the answer is an empty list, never null");
    assertEquals(0, ranges.size());
  }

  @Test
  void expandingAValueTheStoreNeverMarkedIsAnEmptySliceList() {
    Object unmarked = new String("never-marked");
    assertEquals(
        0,
        Store.rangesOf(Store.cellOf(unmarked)).size(),
        "cellOf answers null for an unmarked value; rangesOf must then answer no slices");
  }
}
