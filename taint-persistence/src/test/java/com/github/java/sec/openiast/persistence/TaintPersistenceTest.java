package com.github.java.sec.openiast.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.store.Cell;
import com.github.java.sec.openiast.store.Range;
import com.github.java.sec.openiast.store.Store;
import java.io.File;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Taint data persisted to disk: released under pressure, read back with the same slices, bounded. */
class TaintPersistenceTest {

  private File dir;
  private TaintPersistence persistence;

  @BeforeEach
  void setUp() throws Exception {
    Store.openScope();
    Store.setValueCap(0);
    dir = java.nio.file.Files.createTempDirectory("persist-test").toFile();
  }

  @AfterEach
  void tearDown() {
    if (persistence != null) {
      persistence.close();
    }
    Store.closeScope();
  }

  @Test
  void aPersistedValueReadsBackWithItsSlices() throws Exception {
    String q = "abc";
    Store.tag(q, "http.parameter:q");
    String sql = "SELECT * FROM t WHERE name = '" + q + "'";
    Store.append("SELECT * FROM t WHERE name = '", sql, q, "SELECT * FROM t WHERE name = '".length());
    assertEquals("[30,33)", render(Store.ranges(sql)));

    persistence = new TaintPersistence(PersistenceConfig.of(dir));
    assertTrue(persistence.persist(sql));
    assertTrue(persistence.isPersisted(sql));
    assertNull(Store.cellOf(sql), "the persisted value's root binding is gone from memory");

    Cell back = persistence.readBack(sql);
    assertNotNull(back);
    assertFalse(persistence.isPersisted(sql));
    assertEquals("[30,33)", render(Store.ranges(sql)), "read-back slices are the same slices");
  }

  @Test
  void persistAndReleaseLeavesNoReadBackRow() throws Exception {
    String q = "abc";
    Store.tag(q, "p");
    persistence = new TaintPersistence(PersistenceConfig.of(dir));
    assertTrue(persistence.persistAndRelease(q));
    assertNull(Store.cellOf(q), "the store holds no reference to the released value");
    assertNull(persistence.readBack(q), "release-only mode keeps no read-back row");
    assertEquals(1, persistence.releasedValues());
    assertTrue(persistence.writtenBytes() > 0);
  }

  @Test
  void theTickMovesValuesDownToTheLowWaterMark() throws Exception {
    // Hold the tagged strings: with the store's weak value index, a value the probe drops is
    // collectable and a GC during the tick's encoding sweeps it (correctly). Holding them makes
    // this test about the tick's own accounting.
    java.util.ArrayList<String> tagged = new java.util.ArrayList<String>();
    for (int i = 0; i < 5_000; i++) {
      String v = "v" + i;
      Store.tag(v, "p" + (i & 31));
      tagged.add(v);
    }
    persistence = new TaintPersistence(
        new PersistenceConfig(dir, 1_000, 500, 1 << 20, 64L << 20, 60_000));
    int moved = persistence.tick();
    assertTrue(moved > 0, "past the high-water mark values move to disk");
    assertTrue(Store.trackedValues() <= 1_000 + 8,
        "the tick stops near the low water, tracked=" + Store.trackedValues());
    assertTrue(persistence.indexedValues() > 0);
  }

  @Test
  void theTotalBudgetDeletesTheOldestFile() throws Exception {
    for (int i = 0; i < 2_000; i++) {
      Store.tag("v" + i, "p" + (i & 15));
    }
    persistence = new TaintPersistence(
        new PersistenceConfig(dir, 100, 50, 2_000, 4_000, 60_000));
    for (int i = 0; i < 4_000; i++) {
      persistence.persist("v" + i);
    }
    assertTrue(persistence.fileCount() <= 2,
        "the total byte budget holds, files=" + persistence.fileCount());
    assertEquals(0, persistence.corruptedEntries());
  }

  @Test
  void anExpiredEntryIsDroppedNotDecoded() throws Exception {
    String q = "abc";
    Store.tag(q, "p");
    persistence = new TaintPersistence(
        new PersistenceConfig(dir, 0, 0, 0, 0, 1 /* 1 ms TTL */));
    assertTrue(persistence.persist(q));
    Thread.sleep(20);
    assertNull(persistence.readBack(q), "a stale slice is dropped, not decoded");
    assertTrue(persistence.discardedValues() > 0);
  }

  @Test
  void closeDeletesTheAreaAndSweepRemovesOrphans() throws Exception {
    for (int i = 0; i < 300; i++) {
      Store.tag("v" + i, "p");
    }
    persistence = new TaintPersistence(
        new PersistenceConfig(dir, 100, 50, 1 << 20, 8L << 20, 60_000));
    persistence.tick();
    assertTrue(persistence.writtenBytes() > 0);
    persistence.close();
    persistence = null;
    assertEquals(0, TaintPersistence.orphanedFiles(dir).length, "close deletes its own files");
    File orphan = new File(dir, "taint-123-456.dat");
    java.nio.file.Files.write(orphan.toPath(), new byte[] {1, 2, 3});
    assertEquals(1, TaintPersistence.sweepOrphans(dir));
    assertEquals(0, TaintPersistence.orphanedFiles(dir).length);
  }

  private static String render(List<Range> ranges) {
    StringBuilder out = new StringBuilder();
    for (Range r : ranges) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }
}
