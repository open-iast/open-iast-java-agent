package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.persistence.PersistenceConfig;
import com.github.java.sec.openiast.persistence.TaintPersistence;
import com.github.java.sec.openiast.store.Store;
import java.io.File;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** The store engine drives the persistence tier at a sink boundary; the store stays usable. */
class PersistenceWiringTest {

  @AfterEach
  void tearDown() {
    StoreEngine.uninstall();
    Store.closeScope();
  }

  @Test
  void aSinkTickPersistsPastTheHighWaterMark() throws Exception {
    File dir = java.nio.file.Files.createTempDirectory("persist-wire").toFile();
    StoreEngine engine = new StoreEngine(true, 0, 0, null);
    TaintPersistence persistence = new TaintPersistence(new PersistenceConfig(dir, 100, 2, 1 << 20, 64L << 20, 60_000));
    engine.persistence(persistence);
    engine.install();

    engine.begin("req");
    java.util.List<String> values = new java.util.ArrayList<String>();
    for (int i = 0; i < 1_000; i++) {
      String v = "v" + i;
      Store.tag(v, "p" + (i & 7));
      values.add(v);
    }
    engine.onSink("xss", values.get(0)); // any sink: the boundary that ticks

    engine.tickPersistence();
    assertTrue(persistence.persistedValues() > 0, "the tick moves values past the high water");
    assertTrue(Store.trackedValues() <= 100 + 8);
    // The persistence order moved the top 900 by identity hash; a REMAINING value must still resolve.
    boolean anyRemaining = false;
    for (String v : values) {
      if (Store.cellOf(v) != null) {
        anyRemaining = true;
        break;
      }
    }
    assertTrue(anyRemaining, "the values under the low-water mark stay tracked");
    persistence.close();
  }

  @Test
  void withoutAPersistenceLayerTheTickIsANoop() {
    StoreEngine engine = new StoreEngine(true, 0, 0, null);
    engine.install();
    engine.begin("req");
    for (int i = 0; i < 1_000; i++) {
      Store.tag("v" + i, "p");
    }
    assertEquals(0, engine.tickPersistence());
    assertEquals(1_000, Store.trackedValues());
  }
}
