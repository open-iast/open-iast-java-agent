package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The immutable source bitset: reference-sharing unions, ordering, contains semantics. */
class SourceSetTest {

  @Test
  void unionOfSameSetReturnsItself() {
    SourceSet a = SourceSet.of(1);
    SourceSet same = a.union(SourceSet.of(1));
    assertEquals(a, same);
    assertEquals(1, same.size());
    // The reference path: a set already containing the other is returned unchanged.
    assertTrue(a.containsAll(SourceSet.of(1)));
  }

  @Test
  void unionAcrossSegmentsKeepsMembersAndOrder() {
    SourceSet a = SourceSet.of(0);
    SourceSet b = SourceSet.of(64);
    SourceSet u = a.union(b);
    assertEquals(2, u.size());
    int[] ids = u.ids();
    assertEquals(0, ids[0]);
    assertEquals(64, ids[1]);
    assertTrue(u.contains(0));
    assertTrue(u.contains(64));
    assertFalse(u.contains(5));
  }

  @Test
  void unionIsCommutativeByIdSet() {
    SourceSet a = SourceSet.of(3);
    SourceSet b = SourceSet.of(70).union(SourceSet.of(130));
    assertEquals(a.union(b), b.union(a));
  }

  @Test
  void unionWithEmptyAndNullIsTheOther() {
    SourceSet a = SourceSet.of(5);
    assertEquals(a, a.union(SourceSet.EMPTY));
    assertEquals(a, a.union(null));
    assertEquals(a, SourceSet.EMPTY.union(a));
  }

  @Test
  void threeWayUnionKeepsAll() {
    SourceSet u = SourceSet.of(1).union(SourceSet.of(65)).union(SourceSet.of(129));
    assertEquals(3, u.size());
    assertTrue(u.contains(1) && u.contains(65) && u.contains(129));
  }

  @Test
  void idsAreSortedAndHashable() {
    SourceSet u = SourceSet.of(200).union(SourceSet.of(3));
    assertNotEquals(0, u.hashCode());
    int[] ids = u.ids();
    assertEquals(3, ids[0]);
    assertEquals(200, ids[1]);
  }
}
