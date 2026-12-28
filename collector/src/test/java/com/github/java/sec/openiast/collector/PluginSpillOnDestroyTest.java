package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The live sequence: a console that is down, findings buffered, then the JVM stops the plugin. */
class PluginSpillOnDestroyTest {

  @TempDir Path tempDir;

  @Test
  void destroySpillsWhatAClosedConsoleRefused() throws Exception {
    Path spool = tempDir.resolve("e2e-spool.jsonl");
    CollectorPlugin plugin = new CollectorPlugin();
    plugin.init(
        new CollectorPluginTest.FakeContext(null, "http://127.0.0.1:1/api/v1/agent/ingest", "k")
            .put("spoolFile", spool.toString()));

    Taint.openScope();
    try {
      for (int i = 0; i < 50; i++) {
        String value = new String("evil-" + i);
        Taint.tag(value, "http.parameter:q" + i);
        Taint.sink("xss", value);
      }
    } finally {
      Taint.closeScope();
    }
    // Let at least one flush attempt fail, leaving the findings in the retry buffer.
    Thread.sleep(1500);
    plugin.destroy();

    assertTrue(Files.isRegularFile(spool), "the refused window is spooled at shutdown");
    String text = new String(Files.readAllBytes(spool), java.nio.charset.StandardCharsets.UTF_8);
    int lines = text.split("\n").length;
    System.out.println("spool lines=" + lines + " first=" + text.split("\n")[0]);
    assertEquals('D', text.charAt(0));
  }
}
