package com.github.java.sec.openiast.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import com.github.java.sec.openiast.ai.decision.llm.LlmDecisionEngine;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.ai.llm.LlmException;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The LLM client + decision engine against a local fake chat-completions endpoint. */
class LlmClientTest {

  private HttpServer server;
  private int port;
  private final AtomicInteger requests = new AtomicInteger();
  private volatile int failTimes;
  private volatile int failCode;

  @BeforeEach
  void start() throws Exception {
    requests.set(0);
    failTimes = 0;
    failCode = 500;
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    port = server.getAddress().getPort();
    server.createContext(
        "/v1/chat/completions",
        exchange -> {
          if (requests.incrementAndGet() <= failTimes) {
            exchange.sendResponseHeaders(failCode, -1);
            exchange.close();
            return;
          }
          String content =
              "{\\\"verdict\\\":\\\"CONFIRMED\\\",\\\"confidence\\\":0.9,"
                  + "\\\"actionable\\\":true,\\\"rationale\\\":\\\"clear payload\\\","
                  + "\\\"remediation\\\":\\\"parameterise\\\"}";
          String body = "{\"choices\":[{\"message\":{\"content\":\"" + content + "\"}}]}";
          byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, bytes.length);
          try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
          }
        });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private String endpoint() {
    return "http://127.0.0.1:" + port + "/v1/chat/completions";
  }

  private LlmClient client() {
    return new LlmClient(new LlmClient.Config(endpoint(), "key", "m", 3000, 3, 1));
  }

  @Test
  void theClientReturnsTheModelText() throws Exception {
    String text = client().chat("system", "user");
    assertTrue(text.contains("CONFIRMED"), text);
  }

  @Test
  void theEngineParsesTheDecision() throws Exception {
    LlmDecisionEngine engine = new LlmDecisionEngine(client(), "judge it");
    Decision d =
        engine.evaluate(
            Subject.builder().id("x").category("sqlish").description("d").payload("' OR 1=1").build());
    assertEquals(Verdict.CONFIRMED, d.getVerdict());
    assertTrue(d.getConfidence() >= 0.8);
    assertEquals("parameterise", d.getRemediation());
  }

  @Test
  void anUnconfiguredClientIsUnavailable() {
    LlmClient c = new LlmClient(new LlmClient.Config("", "", "m", 1000));
    assertFalse(c.available());
    assertFalse(new LlmDecisionEngine(c, "s").available());
  }

  @Test
  void aTransientServerErrorIsRetried() throws Exception {
    failTimes = 2;
    String text = client().chat("system", "user");
    assertTrue(text.contains("CONFIRMED"), text);
    assertEquals(3, requests.get());
  }

  @Test
  void aClientErrorIsNotRetried() {
    failTimes = 99;
    failCode = 401;
    LlmException e = assertThrows(LlmException.class, () -> client().chat("system", "user"));
    assertFalse(e.isRetryable());
    assertEquals(1, requests.get());
  }

  @Test
  void retriesAreBounded() {
    failTimes = 99;
    failCode = 500;
    LlmException e = assertThrows(LlmException.class, () -> client().chat("system", "user"));
    assertTrue(e.isRetryable());
    assertEquals(3, requests.get());
  }
}
