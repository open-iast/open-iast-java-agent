package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A spill of a full buffer must never throw away the window it was meant to save. */
class SpillUnderLoadTest {

  @TempDir Path tempDir;

  @Test
  void aFullBufferSpillsWithoutStackOverflow() throws Exception {
    Path spool = tempDir.resolve("spool.jsonl");
    CollectorRemote remote = new CollectorRemote("http://127.0.0.1:1/ingest", "k", spool.toString());
    StringBuilder argument = new StringBuilder();
    for (int i = 0; i < 4000; i++) {
      argument.append("abcde");
    }
    for (int i = 0; i < CollectorRemote.MAX_PENDING; i++) {
      remote.add("{\"ruleId\":\"r" + i + "\",\"argument\":\"" + argument + "\"}");
    }
    remote.spill();
    assertTrue(Files.isRegularFile(spool), "a full buffer is spilled");
    assertTrue(Files.size(spool) > 0);
  }
}
