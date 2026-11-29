package com.github.java.sec.openiast.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.DecisionPipeline;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import com.github.java.sec.openiast.ai.decision.llm.LlmDecisionEngine;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The LLM client + decision engine against a local fake chat-completions endpoint. */
class LlmClientTest {

  private HttpServer server;
  private int port;

  @BeforeEach
  void start() throws Exception {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    port = server.getAddress().getPort();
    server.createContext(
        "/v1/chat/completions",
        exchange -> {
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

  private LlmClient client() {
    return new LlmClient(
        new LlmClient.Config(
            "http://127.0.0.1:" + port + "/v1/chat/completions", "key", "m", 3000));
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
    assertFalse(
        new LlmDecisionEngine(c, "s").available());
  }
}
