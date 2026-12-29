package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * The console exporter: the batch shape the ingest API accepts, and the batching a load test
 * needs. Runs a tiny HTTP receiver rather than mocking the socket, because the wire format is
 * the contract and a mock would test the mock.
 */
class RemoteExportTest {

  /** The collector targets Java 8, so the stream helpers of newer JDKs are not available. */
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
  void findingsAreBatchedIntoOnePostAndCarryTheAgentKey() throws Exception {
    List<String> bodies = new CopyOnWriteArrayList<>();
    List<String> auth = new CopyOnWriteArrayList<>();
    CountDownLatch received = new CountDownLatch(1);
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          auth.add(exchange.getRequestHeaders().getFirst("Authorization"));
          bodies.add(readBody(exchange.getRequestBody()));
          byte[] ok = "{\"queued\":1,\"rejected\":0}".getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, ok.length);
          try (OutputStream out = exchange.getResponseBody()) {
            out.write(ok);
          }
          received.countDown();
        });
    server.start();
    try {
      int port = server.getAddress().getPort();
      CollectorRemote remote = new CollectorRemote("http://127.0.0.1:" + port + "/ingest", "oiak_test");
      // Three findings: the collector batches them into one POST rather than three.
      remote.add("{\"ruleId\":\"a\"}");
      remote.add("{\"ruleId\":\"b\"}");
      remote.add("{\"ruleId\":\"c\"}");
      remote.flush();
      assertTrue(received.await(3, TimeUnit.SECONDS), "a POST should reach the receiver");
      assertTrue(bodies.get(0).contains("\"ruleId\":\"a\""));
      assertTrue(bodies.get(0).contains("\"ruleId\":\"c\""));
      assertTrue(auth.get(0).startsWith("Bearer "));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void theWireCarriesTheServiceNameInTheAgentBlockTheConsoleDerivesServiceFrom() throws Exception {
    // Service identity travels once per batch, in the agent block: the console resolves the
    // service row from the ticket's serviceName (IngestPipeline.java:150) and copies it onto each
    // finding's row. A per-finding copy is not sent, so the agent block is the only place a
    // regression could silently drop the field.
    List<String> bodies = new CopyOnWriteArrayList<>();
    CountDownLatch received = new CountDownLatch(1);
    com.sun.net.httpserver.HttpServer server =
        com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/ingest",
        exchange -> {
          bodies.add(readBody(exchange.getRequestBody()));
          exchange.sendResponseHeaders(200, 0);
          exchange.getResponseBody().close();
          received.countDown();
        });
    server.start();
    try {
      CollectorPlugin plugin = new CollectorPlugin();
      plugin.init(
          new CollectorPluginTest.FakeContext(
                  null, "http://127.0.0.1:" + server.getAddress().getPort() + "/ingest", "oiak_test")
              .put("serviceName", "chain-demo-svc")
              .put("appName", "chain-demo")
              .put("routeCollectEnabled", "false"));
      Taint.openScope();
      try {
        String value = new String("<script>alert(1)</script>");
        Taint.tag(value, "http.parameter:name");
        Taint.sink("xss", value);
      } finally {
        Taint.closeScope();
        plugin.destroy();
      }
      assertTrue(received.await(5, TimeUnit.SECONDS), "a POST should reach the receiver");
      String body = bodies.get(0);
      assertTrue(
          body.contains("\"agent\":{") && body.contains("\"serviceName\":\"chain-demo-svc\""),
          "the agent block must describe its service: " + body);
      assertTrue(
          body.indexOf("\"serviceName\":\"chain-demo-svc\"") < body.indexOf("\"findings\":["),
          "the service travels in the batch's agent block, not repeated per finding: " + body);
    } finally {
      server.stop(0);
    }
  }
}
