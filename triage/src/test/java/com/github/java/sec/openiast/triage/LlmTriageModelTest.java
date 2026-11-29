package com.github.java.sec.openiast.triage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The LLM model against a local fake chat-completions endpoint: it parses the JSON verdict, and
 * the pipeline falls back to the heuristic model when the endpoint fails.
 */
class LlmTriageModelTest {

  private HttpServer server;
  private int port;
  private volatile boolean fail;
  private volatile String replyContent;
  private final AtomicInteger requests = new AtomicInteger();

  @BeforeEach
  void start() throws Exception {
    fail = false;
    requests.set(0);
    replyContent =
        "{\"verdict\":\"CONFIRMED\",\"confidence\":0.9,\"exploitable\":true,"
            + "\"rationale\":\"value is a clear payload\",\"remediation\":\"use prepared statement\"}";
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    port = server.getAddress().getPort();
    server.createContext(
        "/v1/chat/completions",
        exchange -> {
          requests.incrementAndGet();
          if (fail) {
            exchange.sendResponseHeaders(500, -1);
            exchange.close();
            return;
          }
          // Echo the model's content back inside the chat-completions envelope, JSON-escaped.
          String content = replyContent.replace("\"", "\\\"");
          String body =
              "{\"choices\":[{\"message\":{\"content\":\"" + content + "\"}}]}";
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

  private static TriageRequest finding() {
    return TriageRequest.builder()
        .ruleId("sql-injection")
        .kind(RuleKind.SINK)
        .sinkKind("sql")
        .source("http.parameter:q")
        .argument("' OR 1=1 --")
        .slice(0, 12)
        .callSite("com.x.Dao", "query", 10)
        .build();
  }

  @Test
  void parsesTheModelVerdict() throws Exception {
    LlmTriageModel model =
        new LlmTriageModel(
            "http://127.0.0.1:" + port + "/v1/chat/completions", "test-key", "gpt-4o-mini", 3000);
    TriageResult r = model.evaluate(finding());
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertTrue(r.getConfidence() >= 0.8);
    assertTrue(r.getRemediation().toLowerCase().contains("prepared"));
  }

  @Test
  void theCachedModelDedupesARequestBuiltLikeThePlugin() throws Exception {
    // Exactly TriagePlugin.buildRequest's shape: no call site fields set.
    TriageRequest raw =
        TriageRequest.builder()
            .ruleId("sql")
            .kind(RuleKind.SINK)
            .sinkKind("sql")
            .source("http.parameter:q")
            .argument("SELECT id, name FROM users WHERE name = '1' OR '1'='1'")
            .slice(41, 53)
            .build();
    LlmTriageModel model =
        LlmTriageModel.withCache(
            new LlmClient(
                new LlmClient.Config(
                    "http://127.0.0.1:" + port + "/v1/chat/completions", "k", "m", 3000)),
            16,
            60_000);
    model.evaluate(raw);
    model.evaluate(raw);
    assertEquals(1, requests.get());
  }

  @Test
  void theCachedModelCallsTheProviderOnceForARepeatedFinding() throws Exception {
    LlmTriageModel model =
        LlmTriageModel.withCache(
            new LlmClient(
                new LlmClient.Config(
                    "http://127.0.0.1:" + port + "/v1/chat/completions", "k", "m", 3000)),
            16,
            60_000);
    model.evaluate(finding());
    model.evaluate(finding());
    assertEquals(1, requests.get());
  }

  @Test
  void thePipelineFallsBackToHeuristicWhenTheModelFails() {
    fail = true;
    LlmTriageModel model =
        new LlmTriageModel(
            "http://127.0.0.1:" + port + "/v1/chat/completions", "test-key", "gpt-4o-mini", 3000);
    TriageResult r = new TriagePipeline(model).evaluate(finding());
    // The heuristic floor still judges the SQL payload exploitable.
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertEquals("heuristic", r.getModel());
  }
}
