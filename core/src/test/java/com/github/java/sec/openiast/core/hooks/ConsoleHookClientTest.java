package com.github.java.sec.openiast.core.hooks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The wire contract with the console's {@code /api/v1/agent/hooks}: what the agent sends, and what
 * it does with every kind of answer — a 200, a 304, an error status, garbage, and a body too big
 * to be a cut-point list. Runs against a real HTTP server on loopback, so the headers are really
 * on the wire rather than asserted against a mock.
 */
class ConsoleHookClientTest {

  /** A literal stand-in key: this test asserts it is sent, never that it is a secret. */
  private static final String KEY = "test-agent-key-not-a-credential";

  private HttpServer server;
  private String baseUrl;

  /** What the last request carried, recorded before the answer is written. */
  private volatile String seenPath;
  private volatile String seenAuthority;
  private volatile String seenIfNoneMatch;
  private volatile boolean seenBearer;
  /** The handler the next request lands on. */
  private volatile HttpHandler current;

  @BeforeEach
  void startServer() throws IOException {
    // Loopback only: this never leaves the machine.
    server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
    baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    // One context for the whole test, re-pointed per case: HttpServer refuses a duplicate path.
    server.createContext("/", exchange -> {
      seenPath = exchange.getRequestURI().getPath();
      seenAuthority = exchange.getRequestURI().getHost() == null
          ? exchange.getLocalAddress().getHostString()
          : exchange.getRequestURI().getHost();
      String authorization = exchange.getRequestHeaders().getFirst("Authorization");
      seenBearer = authorization != null && authorization.equals("Bearer " + KEY);
      seenIfNoneMatch = exchange.getRequestHeaders().getFirst("If-None-Match");
      try {
        current.handle(exchange);
      } catch (RuntimeException broken) {
        exchange.close();
      }
    });
    server.start();
  }

  @AfterEach
  void stopServer() {
    server.stop(0);
  }

  // ---------------------------------------------------------------------------------------------
  // What the agent sends

  @Test
  void theRequestCarriesTheBearerAndHitsTheHooksRoute() throws Exception {
    ConsoleHookClient client = new ConsoleHookClient(baseUrl, KEY);
    serve(answer(200, valid(3)));
    ConsoleHookClient.Fetch fetch = client.fetch(null);
    assertEquals("/api/v1/agent/hooks", seenPath);
    assertEquals("127.0.0.1", seenAuthority, "the console origin, not a proxy");
    assertTrue(seenBearer, "the agent key is presented as a bearer token");
    assertNull(seenIfNoneMatch, "a cold start has no version to be conditional on");
    assertEquals(3, fetch.version());
    assertEquals(1, fetch.rules().size());
    assertEquals("hooks-v3", fetch.etag());
  }

  @Test
  void aKnownVersionIsSentAsIfNoneMatchAndATrailingSlashIsIgnored() throws Exception {
    // The console's URL is often configured with a trailing slash; the route must still be right.
    ConsoleHookClient client = new ConsoleHookClient(baseUrl + "/", KEY);
    serve(answer(200, valid(3)));
    client.fetch("hooks-v2");
    assertEquals("/api/v1/agent/hooks", seenPath, "the doubled slash was not sent");
    assertEquals("hooks-v2", seenIfNoneMatch, "the held version is offered for a cheap 304");
  }

  // ---------------------------------------------------------------------------------------------
  // What the agent does with each answer

  @Test
  void a304IsNullAndNotAFailure() throws Exception {
    ConsoleHookClient client = new ConsoleHookClient(baseUrl, KEY);
    serve(exchange -> {
      exchange.sendResponseHeaders(304, -1);
      exchange.close();
    });
    assertNull(client.fetch("hooks-v2"), "using the rules it already applied");
  }

  @Test
  void aNon2xxAnswerIsAnIOException() throws Exception {
    ConsoleHookClient client = new ConsoleHookClient(baseUrl, KEY);
    for (int status : new int[] {401, 403, 429, 500, 503}) {
      serve(answer(status, "{\"error\":\"no\"}"));
      IOException refused = assertThrows(IOException.class, () -> client.fetch(null));
      assertEquals("console answered HTTP " + status, refused.getMessage());
    }
  }

  @Test
  void aMalformedAnswerIsRefusedRatherThanHalfApplied() throws Exception {
    ConsoleHookClient client = new ConsoleHookClient(baseUrl, KEY);
    for (String body : new String[] {"", "not json", "{\"version\":1}", "{\"version\":1,\"rules\":3}"}) {
      serve(answer(200, body));
      assertThrows(IOException.class, () -> client.fetch(null), "refused: " + body);
    }
  }

  @Test
  void anAnswerTooBigToBeACutPointListIsRefused() throws Exception {
    // One broken console (or a captive portal) must not turn into an agent-side OOM.
    ConsoleHookClient client = new ConsoleHookClient(baseUrl, KEY);
    int total = ConsoleHookClient.MAX_ANSWER_BYTES + 8192;
    serve(exchange -> {
      exchange.sendResponseHeaders(200, 0); // chunked: the agent has to police the size itself
      OutputStream out = exchange.getResponseBody();
      byte[] chunk = "{\"version\":1,\"rules\":[]}".getBytes(StandardCharsets.UTF_8);
      for (int written = 0; written < total; written += chunk.length) {
        out.write(chunk);
      }
      out.close();
      exchange.close();
    });
    IOException refused = assertThrows(IOException.class, () -> client.fetch(null));
    assertTrue(refused.getMessage().contains("exceeds"),
        "the refusal says why: " + refused.getMessage());
  }

  @Test
  void anAnswerRightAtTheLimitIsStillRead() throws Exception {
    // The limit is a ceiling, not a suggestion: a legitimate answer must not be off by one.
    ConsoleHookClient client = new ConsoleHookClient(baseUrl, KEY);
    String padded = valid(4).replace("{\"version\":4", spaces(ConsoleHookClient.MAX_ANSWER_BYTES - valid(4).length() - 1) + "{\"version\":4");
    serve(answer(200, padded));
    assertNotNull(client.fetch(null), "an answer at the ceiling is accepted");
  }

  // ---------------------------------------------------------------------------------------------
  // Harness

  private void serve(HttpHandler handler) {
    current = handler;
  }

  private static HttpHandler answer(int status, String body) {
    return exchange -> {
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().add("Content-Type", "application/json");
      exchange.getResponseHeaders().add("ETag", "hooks-v" + status);
      exchange.sendResponseHeaders(status, bytes.length);
      exchange.getResponseBody().write(bytes);
      exchange.close();
    };
  }

  private static String valid(int version) {
    return "{\"version\":" + version + ",\"rules\":[{\"id\":1,\"name\":\"findUser\","
        + "\"kind\":\"METHOD\",\"pointcut\":\"execution(* com.example.Database.findUser(..))\","
        + "\"adviceMode\":\"iast-sink\",\"attributes\":\"{}\",\"enabled\":true,"
        + "\"version\":" + version + "}]}";
  }

  private static String spaces(int n) {
    StringBuilder out = new StringBuilder(Math.max(0, n));
    for (int i = 0; i < n; i++) {
      out.append(' ');
    }
    return out.toString();
  }
}
