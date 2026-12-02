package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Provenance (why a value is tainted) and lifecycle (scope close frees the graph). */
class ProvenanceAndLifecycleTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void provenanceShowsTheDeformationPathOldestFirst() {
    String q = "1 OR 1=1";
    Store.tag(q, "q");
    String full = "WHERE id = " + q;
    Store.append(q, full, q, "WHERE id = ".length());
    String trimmed = full.trim();
    Store.trim(full, trimmed, 0, 0);
    List<Provenance.Step> steps = Store.provenance(trimmed);
    assertFalse(steps.isEmpty());
    assertTrue(Provenance.format(steps).contains("APPEND"), Provenance.format(steps));
    // The newest step (deepest in the chain toward the sink) is the trim.
    assertEquals(OpKind.TRIM, steps.get(steps.size() - 1).getKind());
    assertEquals("q", steps.get(0).getSources().get(0),
        "the oldest step carries the original source");
  }

  @Test
  void provenanceOfASourceIsOneStep() {
    String q = "x";
    Store.tag(q, "q");
    List<Provenance.Step> steps = Store.provenance(q);
    assertEquals(1, steps.size());
    assertEquals("q", steps.get(0).getSources().get(0));
  }

  @Test
  void closingTheScopeReleasesEveryCell() {
    String q = "abc";
    Store.tag(q, "q");
    assertEquals(1, Store.aliveCells());
    Store.closeScope();
    Store.openScope();
    assertEquals(0, Store.aliveCells(), "a fresh scope holds no prior cells");
    assertFalse(Store.hasTag(q, "q"));
  }

  @Test
  void manyValuesAfterCloseRegisterNone() {
    for (int i = 0; i < 30; i++) {
      Store.tag("v" + i, "p" + i);
    }
    assertTrue(Store.aliveCells() >= 30);
    Store.closeScope();
    Store.openScope();
    assertEquals(0, Store.aliveCells());
  }

  @Test
  void lifecycleDashboardsTrackScale() {
    String acc = "";
    for (int i = 0; i < 50; i++) {
      String p = "x" + i;
      Store.tag(p, "p" + i);
      String next = acc + p;
      Store.append(acc, next, p, acc.length());
      acc = next;
    }
    assertTrue(Store.stats().maxCells() > 0);
    assertTrue(Store.stats().maxCells() <= 200, "cells stay linear, max=" + Store.stats().maxCells());
  }

  @Test
  void sourceLineageRecordsDerivation() {
    SourceRef root = Store.sourceRef("http.parameter:token");
    SourceRef decoded = Store.derive("http.parameter:token", root, "decode");
    assertTrue(root.parent == null, "the request input is a root");
    java.util.List<String> line = decoded.lineage();
    assertEquals(2, line.size(), "root then the derived form");
    assertEquals("http.parameter:token", line.get(0));
    assertTrue(line.get(1).contains("decode"), line.get(1));
    String v = "plain";
    Store.tag(v, "http.parameter:token");
    assertFalse(Store.lineages(v).isEmpty());
  }
}
