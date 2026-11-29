package com.github.java.sec.openiast.triage;

import com.github.java.sec.openiast.ai.decision.CachingDecisionEngine;
import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.DecisionException;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.llm.LlmDecisionEngine;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;

/**
 * The IAST-domain LLM adapter over the generic {@link LlmDecisionEngine} in the AI module. The
 * transport, the request envelope and the JSON parsing live in the AI module; this supplies the
 * IAST system prompt (asking a model to triage an IAST finding) and maps the AI module's
 * {@link Decision} to the triage {@link TriageResult}.
 */
public final class LlmTriageModel implements TriageModel {

  private static final String SYSTEM_PROMPT =
      "You are a security engineer triaging an IAST finding. Reply ONLY with a JSON object: "
          + "{\"verdict\":\"CONFIRMED|SUSPICIOUS|FALSE_POSITIVE\",\"confidence\":0.0-1.0,"
          + "\"actionable\":true|false,\"rationale\":\"...\",\"remediation\":\"...\"}. "
          + "Judge whether the tainted value can actually be exploited at the sink; be conservative.";

  private final com.github.java.sec.openiast.ai.decision.DecisionEngine engine;

  public LlmTriageModel(String endpoint, String apiKey, String model, int timeoutMs) {
    this(new LlmClient(new LlmClient.Config(endpoint, apiKey, model, timeoutMs)));
  }

  public LlmTriageModel(LlmClient client) {
    this.engine = new LlmDecisionEngine(client, SYSTEM_PROMPT);
  }

  /**
   * The same model behind the AI module's decision cache: repeated occurrences of one finding (a
   * scanner sees the same value at the same sink on every request) are judged once. Keeps the
   * provider's engine name, so the output still says {@code llm}.
   */
  public static LlmTriageModel withCache(LlmClient client, int maxEntries, long ttlMs) {
    return new LlmTriageModel(
        new CachingDecisionEngine(new LlmDecisionEngine(client, SYSTEM_PROMPT), maxEntries, ttlMs));
  }

  private LlmTriageModel(com.github.java.sec.openiast.ai.decision.DecisionEngine engine) {
    this.engine = engine;
  }

  @Override
  public String name() {
    return engine.name();
  }

  @Override
  public boolean available() {
    return engine.available();
  }

  @Override
  public TriageResult evaluate(TriageRequest request) throws TriageException {
    try {
      Decision d = engine.evaluate(toSubject(request));
      String remediation = d.getRemediation();
      if (remediation == null || remediation.isEmpty()) {
        remediation = Remediation.forSink(request.getSinkKind());
      }
      return new TriageResult(
          request.getRuleId(),
          toVerdict(d.getVerdict()),
          d.getConfidence(),
          d.isActionable(),
          d.getRationale(),
          remediation,
          name());
    } catch (DecisionException e) {
      throw new TriageException(e.getMessage(), e);
    }
  }

  private static Subject toSubject(TriageRequest r) {
    java.util.Map<String, Object> signals = new java.util.LinkedHashMap<String, Object>();
    signals.put("kind", r.getKind() == null ? "" : r.getKind().name());
    signals.put("slice", "[" + r.getStart() + "," + r.getEnd() + "]");
    signals.put("callSite", r.getClassName() + "#" + r.getMethodName() + ":" + r.getLineNumber());
    return Subject.builder()
        .id(r.getRuleId())
        .category(r.getSinkKind())
        .description(r.getDescription())
        .payload(r.getArgument())
        .signals(signals)
        .build();
  }

  private static TriageResult.Verdict toVerdict(com.github.java.sec.openiast.ai.decision.Verdict v) {
    switch (v) {
      case CONFIRMED: return TriageResult.Verdict.CONFIRMED;
      case SUSPICIOUS: return TriageResult.Verdict.SUSPICIOUS;
      default: return TriageResult.Verdict.FALSE_POSITIVE;
    }
  }
}
