package com.github.java.sec.openiast.ai.decision.llm;

import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.DecisionEngine;
import com.github.java.sec.openiast.ai.decision.DecisionException;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import com.github.java.sec.openiast.ai.json.Json;
import com.github.java.sec.openiast.ai.json.JsonException;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.ai.llm.LlmException;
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
    Map<String, Object> fields;
    try {
      fields = Json.parseObjectLoose(content);
    } catch (JsonException e) {
      throw new DecisionException("model reply was not JSON: " + e.getMessage(), e);
    }
    String verdictText = Json.string(fields, "verdict");
    Verdict verdict;
    try {
      verdict =
          verdictText == null ? Verdict.SUSPICIOUS : Verdict.valueOf(verdictText.toUpperCase().trim());
    } catch (IllegalArgumentException e) {
      verdict = Verdict.SUSPICIOUS;
    }
    double confidence = Json.number(fields, "confidence", 0.5);
    boolean actionable =
        Json.bool(fields, "actionable", false) || Json.bool(fields, "exploitable", false);
    return new Decision(
        subject.getId(), verdict, confidence, actionable,
        Json.string(fields, "rationale"), Json.string(fields, "remediation"), name());
  }
}
