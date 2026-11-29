package com.github.java.sec.openiast.ai.decision.llm;

import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.DecisionEngine;
import com.github.java.sec.openiast.ai.decision.DecisionException;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.ai.llm.LlmException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A decision engine backed by a language model. It asks the model to judge a {@link Subject} and
 * return a small JSON object, then parses it into a {@link Decision}.
 *
 * <p>It is generic: the system prompt and the reply contract are supplied by the feature (triage
 * passes a "you are a security engineer triaging an IAST finding" prompt; another AIfeature would
 * pass its own). Only the subject's description, category, payload and signals go to the model —
 * never source code unless the feature puts it in the description.
 *
 * <p>Any failure (unconfigured, timeout, non-200, unparseable) becomes a {@link DecisionException},
 * so {@link com.github.java.sec.openiast.ai.decision.DecisionPipeline} falls back to a deterministic
 * engine.
 */
public final class LlmDecisionEngine implements DecisionEngine {

  private final LlmClient client;
  private final String systemPrompt;

  public LlmDecisionEngine(LlmClient client, String systemPrompt) {
    this.client = client;
    this.systemPrompt = systemPrompt;
  }

  @Override
  public String name() {
    return "llm:" + (client == null ? "?" : client.model());
  }

  @Override
  public boolean available() {
    return client != null && client.available();
  }

  @Override
  public Decision evaluate(Subject subject) throws DecisionException {
    if (!available()) {
      throw new DecisionException("LLM engine not configured");
    }
    try {
      String content = client.chat(systemPrompt, buildPrompt(subject));
      return parse(subject, content);
    } catch (LlmException e) {
      throw new DecisionException("LLM decision failed: " + e.getMessage(), e);
    }
  }

  private static String buildPrompt(Subject s) {
    StringBuilder p = new StringBuilder();
    p.append("Subject: ").append(s.getId()).append('\n');
    if (s.getCategory() != null) {
      p.append("Category: ").append(s.getCategory()).append('\n');
    }
    p.append("Description: ").append(s.getDescription()).append('\n');
    if (s.getPayload() != null) {
      String payload = s.getPayload();
      if (payload.length() > 512) {
        payload = payload.substring(0, 512) + "...";
      }
      p.append("Value: ").append(payload).append('\n');
    }
    Map<String, Object> signals = s.getSignals();
    if (!signals.isEmpty()) {
      p.append("Signals:\n");
      for (Map.Entry<String, Object> e : signals.entrySet()) {
        p.append("  ").append(e.getKey()).append('=').append(e.getValue()).append('\n');
      }
    }
    return p.toString();
  }

  private Decision parse(Subject subject, String content) throws DecisionException {
    Map<String, String> fields = parseFlatJson(content);
    String verdictText = fields.get("verdict");
    Verdict verdict;
    try {
      verdict = verdictText == null ? Verdict.SUSPICIOUS : Verdict.valueOf(verdictText.toUpperCase().trim());
    } catch (IllegalArgumentException e) {
      verdict = Verdict.SUSPICIOUS;
    }
    double confidence = parseDouble(fields.get("confidence"), 0.5);
    boolean actionable = "true".equalsIgnoreCase(fields.get("actionable"))
        || "true".equalsIgnoreCase(fields.get("exploitable"));
    return new Decision(
        subject.getId(), verdict, confidence, actionable,
        fields.get("rationale"), fields.get("remediation"), name());
  }

  /** Parse a flat JSON object (string/number/boolean fields) into a map; tolerant of junk. */
  static Map<String, String> parseFlatJson(String content) throws DecisionException {
    Map<String, String> out = new LinkedHashMap<String, String>();
    if (content == null) {
      throw new DecisionException("empty model reply");
    }
    int i = 0;
    while (i < content.length()) {
      int keyStart = content.indexOf('"', i);
      if (keyStart < 0) {
        break;
      }
      int keyEnd = content.indexOf('"', keyStart + 1);
      if (keyEnd < 0) {
        break;
      }
      String key = content.substring(keyStart + 1, keyEnd);
      int colon = content.indexOf(':', keyEnd);
      if (colon < 0) {
        break;
      }
      int valueStart = colon + 1;
      while (valueStart < content.length() && Character.isWhitespace(content.charAt(valueStart))) {
        valueStart++;
      }
      if (valueStart >= content.length()) {
        break;
      }
      if (content.charAt(valueStart) == '"') {
        int end = valueStart + 1;
        StringBuilder val = new StringBuilder();
        for (; end < content.length(); end++) {
          char c = content.charAt(end);
          if (c == '\\' && end + 1 < content.length()) {
            val.append(content.charAt(++end));
            continue;
          }
          if (c == '"') {
            break;
          }
          val.append(c);
        }
        out.put(key, val.toString());
        i = end + 1;
      } else {
        int end = valueStart;
        while (end < content.length() && ",}".indexOf(content.charAt(end)) < 0) {
          end++;
        }
        out.put(key, content.substring(valueStart, end).trim());
        i = end;
      }
    }
    return out;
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
}
