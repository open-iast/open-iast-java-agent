package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The channel's semantics beyond the happy path: batching by the console's limits, a bounded
 * buffer, the identity block, the heartbeat, and the spool that survives a restart.
 */
class RemoteChannelTest {

  @TempDir Path tempDir;

  private static String readBody(java.io.InputStream in) throws java.io.IOException {
    java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
    byte[] chunk = new byte[4096];
    int read;
    while ((read = in.read(chunk)) != -1) {
      buffer.write(chunk, 0, read);
    }
    return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
  }

  @Test
  void findingsAreSplitIntoBatchesTheConsoleAccepts() throws Exception {
    List<String> bodies = new CopyOnWriteArrayList<>();
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          bodies.add(readBody(exchange.getRequestBody()));
          byte[] ok = "{\"queued\":1,\"rejected\":0}".getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, ok.length);
          try (OutputStream out = exchange.getResponseBody()) {
            out.write(ok);
          }
        });
    server.start();
    try {
      CollectorRemote remote = new CollectorRemote(
          "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test");
      // 1201 findings: two full batches of 500 and a remainder of 201, never one oversized POST.
      for (int i = 0; i < 1201; i++) {
        remote.add("{\"ruleId\":\"r" + i + "\"}");
      }
      remote.flush();
      assertEquals(3, bodies.size(), "1201 findings make three batches at a 500-finding cap");
      int total = 0;
      for (String body : bodies) {
        int count = body.split("\"ruleId\"").length - 1;
        assertTrue(count <= CollectorRemote.MAX_BATCH_FINDINGS, "no batch over the limit");
        total += count;
      }
      assertEquals(1201, total, "every finding was sent");
      assertEquals(0, remote.queuedFindingCount());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void everyPostCarriesTheAgentIdentityBlock() throws Exception {
    List<String> bodies = new CopyOnWriteArrayList<>();
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          bodies.add(readBody(exchange.getRequestBody()));
          exchange.sendResponseHeaders(200, 0);
          exchange.getResponseBody().close();
        });
    server.start();
    try {
      CollectorRemote remote = new CollectorRemote(
          "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test");
      remote.setAgentJson("{\"hostName\":\"h\",\"appName\":\"a\",\"projectKey\":\"payments\"}");
      remote.add("{\"ruleId\":\"xss\"}");
      remote.flush();
      assertTrue(bodies.get(0).contains("\"agent\":{\"hostName\":\"h\""));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void aFailedPostKeepsTheBatchAndTheDroppedCounter() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          readBody(exchange.getRequestBody());
          if (calls.incrementAndGet() == 1) {
            exchange.sendResponseHeaders(503, 0);
          } else {
            exchange.sendResponseHeaders(200, 0);
          }
          exchange.getResponseBody().close();
        });
    server.start();
    try {
      CollectorRemote remote = new CollectorRemote(
          "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test");
      remote.add("{\"ruleId\":\"a\"}");
      try {
        remote.flush();
        assertTrue(false, "the 503 must surface");
      } catch (java.io.IOException expected) {
        // The console refused it; the batch must still be buffered.
      }
      assertEquals(1, remote.queuedFindingCount(), "the batch is retried, not lost");
      remote.flush();
      assertEquals(0, remote.queuedFindingCount());
    } finally {
      server.stop(0);
    }
  }

  @Test
  void theWireCarriesTheDroppedCounterOnlyWhenThereWasLoss() throws Exception {
    // The console reads one set of field names; this pins the two optional keys. A body with no
    // loss must not carry a "dropped" key (the console's null/0 handling is the same, but a
    // always-present 0 would make "absent" untestable), and a body with loss must carry the count
    // as a JSON number, or the console's Long field would fail to deserialise.
    List<String> bodies = new CopyOnWriteArrayList<>();
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          bodies.add(readBody(exchange.getRequestBody()));
          exchange.sendResponseHeaders(200, 0);
          exchange.getResponseBody().close();
        });
    server.start();
    try {
      CollectorRemote clean = new CollectorRemote(
          "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test");
      clean.add("{\"ruleId\":\"a\"}");
      clean.addRoute("{\"path\":\"/orders/{id}\"}");
      clean.flush();
      String happy = bodies.get(0);
      assertFalse(happy.contains("\"dropped\""), "no loss, no dropped key: " + happy);
      assertTrue(happy.contains("\"routes\":["), "a collected route travels with the batch");

      // Past the bound the oldest are dropped; the next POST reports the count once.
      CollectorRemote overloaded = new CollectorRemote(
          "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test");
      for (int i = 0; i < CollectorRemote.MAX_PENDING + 3; i++) {
        overloaded.add("{\"ruleId\":\"r" + i + "\"}");
      }
      overloaded.flush();
      String firstAfterLoss = bodies.get(1);
      assertTrue(
          firstAfterLoss.contains("\"dropped\":" + 3 + ",")
              || firstAfterLoss.contains("\"dropped\":" + 3 + "}"),
          "the loss is reported as a number: " + firstAfterLoss);
    } finally {
      server.stop(0);
    }
  }

  @Test
  void theBufferDropsTheOldestPastItsBoundAndCountsIt() {
    CollectorRemote remote = new CollectorRemote("http://127.0.0.1:1/ingest", "oiak_test");
    for (int i = 0; i < CollectorRemote.MAX_PENDING + 25; i++) {
      remote.add("{\"n\":" + i + "}");
    }
    assertEquals(CollectorRemote.MAX_PENDING, remote.queuedFindingCount());
    assertEquals(25, remote.droppedSinceLastReport());
  }

  @Test
  void aSpilledBufferIsReloadedOnTheNextStart() throws Exception {
    Path spool = tempDir.resolve("nested/spool.jsonl");
    CollectorRemote first = new CollectorRemote("http://127.0.0.1:1/ingest", "oiak_test",
        spool.toString());
    first.add("{\"ruleId\":\"sql\",\"argument\":\"a b c\"}");
    first.add("{\"ruleId\":\"xss\"}");
    first.addRoute("{\"path\":\"/a\"}");
    first.spill();
    assertTrue(Files.isRegularFile(spool), "the spool is written");

    CollectorRemote next = new CollectorRemote("http://127.0.0.1:1/ingest", "oiak_test",
        spool.toString());
    next.reload();
    assertEquals(2, next.queuedFindingCount(), "both findings came back");
    assertEquals(1, next.queuedRouteCount(), "the route came back too");
    assertFalse(Files.exists(spool), "the spool is consumed once");
  }

  @Test
  void aCorruptSpoolIsDiscardedRatherThanFatal() throws Exception {
    Path spool = tempDir.resolve("bad.jsonl");
    Files.write(spool, "garbage that is not a spool".getBytes(StandardCharsets.UTF_8));
    CollectorRemote remote =
        new CollectorRemote("http://127.0.0.1:1/ingest", "oiak_test", spool.toString());
    remote.reload();
    assertEquals(0, remote.queuedFindingCount());
    assertFalse(Files.exists(spool), "a corrupt spool is removed");
  }

  @Test
  void aRouteCollectedDuringAPostStillReachesTheConsole() throws Exception {
    // The transformer keeps adding routes while the flusher is posting. The success path of a
    // POST must acknowledge only what that POST carried; clearing the whole deque would drop the
    // mid-flight route, and the collector's `seen` set means it would never be collected again.
    List<String> bodies = new CopyOnWriteArrayList<>();
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          bodies.add(readBody(exchange.getRequestBody()));
          try {
            Thread.sleep(300); // a slow console, long enough for a route to arrive mid-POST
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
          exchange.sendResponseHeaders(200, 0);
          exchange.getResponseBody().close();
        });
    server.start();
    try {
      CollectorRemote remote = new CollectorRemote(
          "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test");
      remote.add("{\"ruleId\":\"a\"}");
      remote.addRoute("{\"path\":\"/first\"}");
      Thread poster = new Thread(() -> {
        try {
          remote.flush();
        } catch (java.io.IOException e) {
          throw new RuntimeException(e);
        }
      });
      poster.start();
      Thread.sleep(100); // the POST is in flight now
      remote.addRoute("{\"path\":\"/arrived-mid-post\"}");
      poster.join(5000);
      boolean delivered = false;
      for (String body : bodies) {
        delivered |= body.contains("/arrived-mid-post");
      }
      assertTrue(delivered, "the route that arrived mid-POST is still sent, not dropped");
      assertEquals(0, remote.queuedRouteCount(), "and nothing is left behind");
    } finally {
      server.stop(0);
    }
  }

  @Test
  void theHeartbeatHitsTheSiblingPingEndpoint() throws Exception {
    List<String> paths = new CopyOnWriteArrayList<>();
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/api/v1/agent",
        exchange -> {
          paths.add(exchange.getRequestURI().getPath());
          exchange.sendResponseHeaders(200, 0);
          exchange.getResponseBody().close();
        });
    server.start();
    try {
      CollectorPlugin plugin = new CollectorPlugin();
      // A FakeContext with findingUrl set makes init derive the ping URL; pingRemote is then
      // driven directly instead of waiting for the scheduler.
      plugin.init(
          new CollectorPluginTest.FakeContext(
              null,
              "http://127.0.0.1:" + server.getAddress().getPort() + "/api/v1/agent/ingest",
              "oiak_test"));
      plugin.pingRemote();
      plugin.destroy();
      assertTrue(paths.contains("/api/v1/agent/ping"), "a quiet agent still proves it runs");
    } finally {
      server.stop(0);
    }
  }
}
