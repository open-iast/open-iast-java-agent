package com.github.java.sec.openiast.core.hooks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Whether a pull costs the console a TCP connection.
 *
 * <p>An agent pulls its cut-points every 30 seconds for the life of the JVM; the difference between
 * one connection per pull and one connection per agent is a handshake (and, behind https, a full
 * TLS handshake) per agent per pull. The JDK's {@code HttpURLConnection} keeps connections alive
 * only when every answer is read to its end, so a client that abandons an error body silently
 * re-opens a connection on the next pull — which is exactly the case a struggling console is in.
 *
 * <p>This test runs a hand-written HTTP/1.1 server on loopback and counts accepted sockets, because
 * the JDK's own {@code HttpServer} does not parse what it writes and therefore cannot observe
 * connection reuse on every parse. Loopback only: nothing leaves the machine.
 */
class ConsoleHookConnectionTest {

  private static final String KEY = "test-agent-key-not-a-credential";

  private ServerSocket server;
  private String baseUrl;
  /** Accepted TCP connections since the last reset: the number this test is about. */
  private final AtomicInteger accepted = new AtomicInteger();
  private final AtomicInteger requests = new AtomicInteger();
  /** How each request is answered; set per case before a fetch. */
  private volatile int status = 200;
  private volatile String body = "{\"version\":1,\"rules\":[]}";

  @BeforeEach
  void startServer() throws IOException {
    server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
    baseUrl = "http://127.0.0.1:" + server.getLocalPort();
    Thread accepting = new Thread(this::acceptLoop, "hook-test-accept");
    accepting.setDaemon(true);
    accepting.start();
  }

  @AfterEach
  void stopServer() {
    try {
      server.close();
    } catch (IOException ignored) {
      // Already closed.
    }
  }

  private void acceptLoop() {
    while (!server.isClosed()) {
      try {
        Socket socket = server.accept();
        accepted.incrementAndGet();
        Thread serving = new Thread(() -> serve(socket), "hook-test-serve");
        serving.setDaemon(true);
        serving.start();
      } catch (IOException stopping) {
        return;
      }
    }
  }

  /** One connection, many requests: this is what the client is meant to keep alive. */
  private void serve(Socket socket) {
    try (Socket sock = socket) {
      sock.setSoTimeout(10_000);
      BufferedReader in = new BufferedReader(
          new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
      OutputStream out = sock.getOutputStream();
      while (true) {
        String request = in.readLine();
        if (request == null) {
          return; // the client closed the connection
        }
        while (true) {
          String header = in.readLine();
          if (header == null || header.isEmpty()) {
            break;
          }
        }
        requests.incrementAndGet();
        out.write(answer(status, body).getBytes(StandardCharsets.UTF_8));
        out.flush();
      }
    } catch (IOException ended) {
      // The client went away; that is a normal end for a test server.
    }
  }

  private static String answer(int status, String body) {
    if (status == 304) {
      return "HTTP/1.1 304 Not Modified\r\nETag: hooks-v1\r\nConnection: keep-alive\r\n\r\n";
    }
    return "HTTP/1.1 " + status + " Answer\r\nContent-Type: application/json\r\nContent-Length: "
        + body.getBytes(StandardCharsets.UTF_8).length
        + "\r\nETag: hooks-v1\r\nConnection: keep-alive\r\n\r\n" + body;
  }

  private ConsoleHookClient client() {
    return new ConsoleHookClient(baseUrl, KEY);
  }

  // ---------------------------------------------------------------------------------------------
  // The hot path: a quiet project pulls and pulls, and the console sees one connection

  @Test
  void threeQuietPullsShareOneConnection() throws Exception {
    status = 304;
    ConsoleHookClient client = client();
    for (int i = 0; i < 3; i++) {
      assertNull(client.fetch(i == 0 ? null : "hooks-v1"), "a 304 is not a change");
    }
    assertEquals(3, requests.get(), "three pulls really happened");
    assertEquals(1, accepted.get(), "and the console paid for one TCP connection, not three");
  }

  @Test
  void aChangedAnswerIsReadToItsEndAndTheNextPullReusesTheConnection() throws Exception {
    status = 200;
    body = "{\"version\":1,\"rules\":[]}";
    ConsoleHookClient client = client();
    assertEquals(1, client.fetch(null).version());
    assertEquals(1, client.fetch("hooks-v1").version(), "the second 200 was read whole too");
    assertEquals(1, accepted.get(), "the answer body was drained, so the socket went back in the pool");
  }

  // ---------------------------------------------------------------------------------------------
  // The path that used to leak a connection: a console answering with an error

  @Test
  void aRefusedAnswerDoesNotCostTheNextPullAConnection() throws Exception {
    status = 503;
    body = "{\"error\":\"SERVICE_BUSY\",\"message\":\"try later\"}";
    ConsoleHookClient client = client();
    for (int i = 0; i < 3; i++) {
      IOException refused = assertThrows(IOException.class, () -> client.fetch(null));
      assertEquals("console answered HTTP 503", refused.getMessage(),
          "the caller still learns the status, not the drain");
    }
    assertEquals(1, accepted.get(),
        "the error body was drained, so a console that is failing stays reachable on one connection");
  }

  @Test
  void aFailedAnswerStillReportsTheStatusWhenItsBodyCannotBeRead() throws Exception {
    // An answer that ends before the client finished draining must not replace the diagnosis.
    // The server closes the socket right after a body shorter than its Content-Length promised.
    status = 500;
    body = "";
    ConsoleHookClient client = client();
    IOException refused = assertThrows(IOException.class, () -> client.fetch(null));
    assertEquals("console answered HTTP 500", refused.getMessage(),
        "the status is the diagnosis; a short body is not reported as the problem");
  }

  @Test
  void aFourthPullAfterAFailureStillReusesTheSocketItJustDrained() throws Exception {
    // The real fleet shape: a failure, then the retry succeeds, then quiet again.
    status = 500;
    body = "{\"error\":\"boom\"}";
    ConsoleHookClient client = client();
    assertThrows(IOException.class, () -> client.fetch(null));
    status = 304;
    for (int i = 0; i < 2; i++) {
      assertNull(client.fetch("hooks-v1"));
    }
    assertEquals(1, accepted.get(), "the failed pull's connection served the recovered ones too");
  }
}
