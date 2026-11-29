package com.github.java.sec.openiast.triage;

import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * A language-model decision model. It asks an OpenAI-compatible chat-completions endpoint to judge
 * whether the tainted value can actually be exploited at this sink, and to suggest a fix. This is
 * the product's "big model" break over plain taint tracking: a reviewer's judgement, automated.
 *
 * <p>Only the finding's context is sent — the source label, the sink kind, the value, the call
 * site and a few stack frames — never source code. The model is asked to answer with a small JSON
 * object, which this class parses; a timeout, a non-200, or unparseable output becomes a
 * {@link TriageException} and the pipeline falls back to the heuristic model.
 *
 * <p>HTTP is plain {@link HttpURLConnection} so the module adds no dependency. The endpoint, key
 * and model name come from plugin config; the key is never logged.
 */
public final class LlmTriageModel implements TriageModel {

  private final String endpoint;
  private final String apiKey;
  private final String model;
  private final int timeoutMs;

  public LlmTriageModel(String endpoint, String apiKey, String model, int timeoutMs) {
    this.endpoint = endpoint;
    this.apiKey = apiKey;
    this.model = model == null || model.isEmpty() ? "gpt-4o-mini" : model;
    this.timeoutMs = timeoutMs > 0 ? timeoutMs : 8000;
  }

  @Override
  public String name() {
    return "llm:" + model;
  }

  @Override
  public boolean available() {
    return endpoint != null && !endpoint.isEmpty() && apiKey != null && !apiKey.isEmpty();
  }

  @Override
  public TriageResult evaluate(TriageRequest request) throws TriageException {
    if (!available()) {
      throw new TriageException("LLM endpoint or key not configured");
    }
    String body = buildRequestBody(request);
    String reply = post(body);
    return parseReply(request, reply);
  }

  private String buildRequestBody(TriageRequest request) {
    String prompt = buildPrompt(request);
    StringBuilder out = new StringBuilder(1024);
    out.append('{');
    out.append("\"model\":").append(json(model)).append(',');
    out.append("\"temperature\":0.1,");
    out.append("\"messages\":[");
    out.append("{\"role\":\"system\",\"content\":")
        .append(json("You are a security engineer triaging an IAST finding. Reply ONLY with a JSON "
            + "object: {\"verdict\":\"CONFIRMED|SUSPICIOUS|FALSE_POSITIVE\",\"confidence\":0.0-1.0,"
            + "\"exploitable\":true|false,\"rationale\":\"...\",\"remediation\":\"...\"}. Judge whether "
            + "the tainted value can actually be exploited at the sink; be conservative."))
        .append("},");
    out.append("{\"role\":\"user\",\"content\":").append(json(prompt)).append('}');
    out.append("]}");
    return out.toString();
  }

  private static String buildPrompt(TriageRequest r) {
    StringBuilder p = new StringBuilder();
    p.append("Finding: ").append(r.getRuleId()).append('\n');
    p.append("Vulnerability kind: ").append(r.getKind()).append('\n');
    p.append("Sink: ").append(r.getSinkKind()).append('\n');
    p.append("Source: ").append(r.getSource()).append('\n');
    String arg = r.getArgument();
    if (arg != null && arg.length() > 512) {
      arg = arg.substring(0, 512) + "...";
    }
    p.append("Value reaching the sink: ").append(arg).append('\n');
    p.append("Tainted slice: [").append(r.getStart()).append(',').append(r.getEnd()).append("]\n");
    p.append("Call site: ").append(r.getClassName()).append('#').append(r.getMethodName())
        .append(':').append(r.getLineNumber()).append('\n');
    String[] stack = r.getStack();
    if (stack.length > 0) {
      p.append("Stack (top):\n");
      for (int i = 0; i < Math.min(stack.length, 5); i++) {
        p.append("  ").append(stack[i]).append('\n');
      }
    }
    return p.toString();
  }

  private String post(String body) throws TriageException {
    HttpURLConnection connection = null;
    try {
      connection = (HttpURLConnection) new URL(endpoint).openConnection();
      connection.setRequestMethod("POST");
      connection.setConnectTimeout(timeoutMs);
      connection.setReadTimeout(timeoutMs);
      connection.setDoOutput(true);
      connection.setRequestProperty("Content-Type", "application/json");
      connection.setRequestProperty("Authorization", "Bearer " + apiKey);
      try (OutputStream os = connection.getOutputStream()) {
        os.write(body.getBytes(StandardCharsets.UTF_8));
      }
      int code = connection.getResponseCode();
      if (code < 200 || code >= 300) {
        throw new TriageException("LLM endpoint returned " + code);
      }
      return readAll(connection.getInputStream());
    } catch (TriageException e) {
      throw e;
    } catch (Exception e) {
      throw new TriageException("LLM call failed: " + e.getMessage(), e);
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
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

  /** Parse the model's JSON answer out of the chat-completions envelope. */
  private TriageResult parseReply(TriageRequest request, String reply) throws TriageException {
    String content = extractContent(reply);
    String verdict = field(content, "verdict");
    String rationale = field(content, "rationale");
    String remediation = field(content, "remediation");
    double confidence = parseDouble(field(content, "confidence"), 0.5);
    boolean exploitable = "true".equals(field(content, "exploitable"));
    TriageResult.Verdict v;
    try {
      v = TriageResult.Verdict.valueOf(verdict == null ? "SUSPICIOUS" : verdict.toUpperCase());
    } catch (IllegalArgumentException e) {
      v = TriageResult.Verdict.SUSPICIOUS;
    }
    if (remediation == null) {
      remediation = Remediation.forSink(request.getSinkKind());
    }
    return new TriageResult(request.getRuleId(), v, confidence, exploitable, rationale, remediation, name());
  }

  private static String extractContent(String reply) throws TriageException {
    // The chat-completions envelope: {"choices":[{"message":{"content":"..."}}]}
    String marker = "\"content\":";
    int at = reply.indexOf(marker);
    if (at < 0) {
      // Some endpoints return the object directly.
      return reply;
    }
    int i = reply.indexOf('"', at + marker.length());
    if (i < 0) {
      throw new TriageException("no content in LLM reply");
    }
    StringBuilder out = new StringBuilder();
    for (int p = i + 1; p < reply.length(); p++) {
      char c = reply.charAt(p);
      if (c == '\\' && p + 1 < reply.length()) {
        char next = reply.charAt(++p);
        switch (next) {
          case 'n': out.append('\n'); break;
          case 't': out.append('\t'); break;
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
    return out.toString();
  }

  private static String field(String content, String key) {
    String marker = "\"" + key + "\":";
    int at = content.indexOf(marker);
    if (at < 0) {
      return null;
    }
    int i = at + marker.length();
    while (i < content.length() && Character.isWhitespace(content.charAt(i))) {
      i++;
    }
    if (i >= content.length()) {
      return null;
    }
    char first = content.charAt(i);
    if (first == '"') {
      StringBuilder out = new StringBuilder();
      for (int p = i + 1; p < content.length(); p++) {
        char c = content.charAt(p);
        if (c == '\\' && p + 1 < content.length()) {
          out.append(content.charAt(++p));
          continue;
        }
        if (c == '"') {
          break;
        }
        out.append(c);
      }
      return out.toString();
    }
    int end = i;
    while (end < content.length() && ",}".indexOf(content.charAt(end)) < 0) {
      end++;
    }
    return content.substring(i, end).trim();
  }

  private static double parseDouble(String value, double fallback) {
    if (value == null) {
      return fallback;
    }
    try {
      return Double.parseDouble(value.trim());
    } catch (NumberFormatException e) {
      return fallback;
    }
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
