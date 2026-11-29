package com.github.java.sec.openiast.ai.llm;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * The generic chat-completions client every AI feature shares. It speaks the OpenAI-compatible
 * {@code POST /chat/completions} protocol (which most providers mirror), so switching providers is
 * a config change, not a code change.
 *
 * <p>It is provider-agnostic on purpose: it knows a system prompt and a user prompt, returns the
 * model's text, and nothing about IAST. A feature built on it (triage, a fix suggester, a rule
 * generator) supplies its own prompts and parses its own reply.
 *
 * <p>Plain {@link HttpURLConnection} and Java 8 — no HTTP library, no JSON library. The caller
 * passes prompt strings and receives a string; JSON is the caller's concern. Timeouts and
 * non-2xx responses surface as {@link LlmException} so a feature can fall back to a deterministic
 * path.
 */
public final class LlmClient {

  /** A client's immutable configuration. */
  public static final class Config {
    private final String endpoint;
    private final String apiKey;
    private final String model;
    private final int timeoutMs;
    private final int maxAttempts;
    private final long retryBaseMs;

    public Config(String endpoint, String apiKey, String model, int timeoutMs) {
      this(endpoint, apiKey, model, timeoutMs, 3, 200);
    }

    /**
     * @param maxAttempts total tries for a retryable failure (1 = no retry)
     * @param retryBaseMs first backoff; doubles per retry, capped at 2 s
     */
    public Config(
        String endpoint,
        String apiKey,
        String model,
        int timeoutMs,
        int maxAttempts,
        long retryBaseMs) {
      this.endpoint = endpoint;
      this.apiKey = apiKey;
      this.model = model == null || model.isEmpty() ? "gpt-4o-mini" : model;
      this.timeoutMs = timeoutMs > 0 ? timeoutMs : 8000;
      this.maxAttempts = maxAttempts > 0 ? maxAttempts : 1;
      this.retryBaseMs = retryBaseMs >= 0 ? retryBaseMs : 200;
    }

    /** Build a config from a named key set, tolerating missing values (availability decides). */
    public static Config from(String endpoint, String apiKey, String model, int timeoutMs) {
      return new Config(endpoint, apiKey, model, timeoutMs);
    }

    public boolean isConfigured() {
      return endpoint != null && !endpoint.isEmpty() && apiKey != null && !apiKey.isEmpty();
    }

    public String endpoint() { return endpoint; }
    public String apiKey() { return apiKey; }
    public String model() { return model; }
    public int timeoutMs() { return timeoutMs; }
    public int maxAttempts() { return maxAttempts; }
    public long retryBaseMs() { return retryBaseMs; }
  }

  private final Config config;

  public LlmClient(Config config) {
    this.config = config;
  }

  /** Whether this client can make calls (endpoint and key set). */
  public boolean available() {
    return config != null && config.isConfigured();
  }

  /** The model name this client calls. */
  public String model() {
    return config == null ? "" : config.model();
  }

  /**
   * Ask the model, with a system prompt and a user prompt, for a free-text reply.
   *
   * @param system the system prompt (the model's role and output contract)
   * @param user the user prompt (the specific request)
   * @return the model's reply text (the {@code content} of the first choice)
   * @throws LlmException when the client is unconfigured, the call fails, times out, or returns
   *     nothing usable
   */
  public String chat(String system, String user) throws LlmException {
    if (!available()) {
      throw new LlmException("LLM endpoint or key not configured");
    }
    if (system == null || user == null) {
      throw new LlmException("system and user prompts are required");
    }
    String body = requestBody(system, user, config.model(), 0.1);
    LlmException last = null;
    for (int attempt = 1; attempt <= config.maxAttempts(); attempt++) {
      try {
        String reply = post(body);
        String content = extractContent(reply);
        if (content == null) {
          throw new LlmException("LLM reply had no content", true);
        }
        return content;
      } catch (LlmException e) {
        last = e;
        // A 4xx (bad key, bad request) will not improve by repeating it.
        if (!e.isRetryable() || attempt == config.maxAttempts()) {
          throw e;
        }
        sleepBackoff(attempt);
      }
    }
    throw last != null ? last : new LlmException("LLM call failed");
  }

  /** Exponential backoff between retries, capped at 2 s so a bad provider cannot stall triage. */
  private void sleepBackoff(int attempt) throws LlmException {
    long delay = config.retryBaseMs() << Math.min(attempt - 1, 4);
    if (delay > 2000) {
      delay = 2000;
    }
    if (delay <= 0) {
      return;
    }
    try {
      Thread.sleep(delay);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new LlmException("interrupted while retrying", false, e);
    }
  }

  private String requestBody(String system, String user, String model, double temperature) {
    StringBuilder out = new StringBuilder(1024);
    out.append('{');
    out.append("\"model\":").append(json(model)).append(',');
    out.append("\"temperature\":").append(temperature).append(',');
    out.append("\"messages\":[");
    out.append("{\"role\":\"system\",\"content\":").append(json(system)).append("},");
    out.append("{\"role\":\"user\",\"content\":").append(json(user)).append('}');
    out.append("]}");
    return out.toString();
  }

  private String post(String body) throws LlmException {
    HttpURLConnection connection = null;
    try {
      connection = (HttpURLConnection) new URL(config.endpoint()).openConnection();
      connection.setRequestMethod("POST");
      connection.setConnectTimeout(config.timeoutMs());
      connection.setReadTimeout(config.timeoutMs());
      connection.setDoOutput(true);
      connection.setRequestProperty("Content-Type", "application/json");
      connection.setRequestProperty("Authorization", "Bearer " + config.apiKey());
      try (OutputStream os = connection.getOutputStream()) {
        os.write(body.getBytes(StandardCharsets.UTF_8));
      }
      int code = connection.getResponseCode();
      if (code < 200 || code >= 300) {
        // 429 and 5xx are transient; other 4xx are a client/permission problem.
        throw new LlmException("LLM endpoint returned " + code, code == 429 || code >= 500);
      }
      return readAll(connection.getInputStream());
    } catch (LlmException e) {
      throw e;
    } catch (Exception e) {
      // Timeouts, connection resets and DNS hiccups are worth another try.
      throw new LlmException("LLM call failed: " + e.getMessage(), true, e);
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }

  /** Pull the {@code content} of the first choice out of the chat-completions envelope. */
  static String extractContent(String reply) {
    if (reply == null) {
      return null;
    }
    String marker = "\"content\":";
    int at = reply.indexOf(marker);
    if (at < 0) {
      // Some endpoints return the object directly; the caller may still parse it.
      return reply.trim().isEmpty() ? null : reply;
    }
    int i = reply.indexOf('"', at + marker.length());
    if (i < 0) {
      return null;
    }
    StringBuilder out = new StringBuilder();
    for (int p = i + 1; p < reply.length(); p++) {
      char c = reply.charAt(p);
      if (c == '\\' && p + 1 < reply.length()) {
        char next = reply.charAt(++p);
        switch (next) {
          case 'n': out.append('\n'); break;
          case 't': out.append('\t'); break;
          case 'r': out.append('\r'); break;
          case '"': out.append('"'); break;
          case '\\': out.append('\\'); break;
          default: out.append(next);
        }
        continue;
      }
      if (c == '"') {
        break;
      }
      out.append(c);
    }
    return out.length() == 0 ? null : out.toString();
  }

  private static String readAll(InputStream in) throws java.io.IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[4096];
    int n;
    while ((n = in.read(buf)) != -1) {
      out.write(buf, 0, n);
    }
    return new String(out.toByteArray(), StandardCharsets.UTF_8);
  }

  private static String json(String s) {
    StringBuilder out = new StringBuilder("\"");
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"': out.append("\\\""); break;
        case '\\': out.append("\\\\"); break;
        case '\n': out.append("\\n"); break;
        case '\r': out.append("\\r"); break;
        case '\t': out.append("\\t"); break;
        default:
          if (c < 0x20) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
      }
    }
    return out.append('"').toString();
  }
}
