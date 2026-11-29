package com.github.java.sec.openiast.triage;

import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.SignalRuleEngine;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import java.util.ArrayList;
import java.util.List;

/**
 * The IAST-domain adapter over the generic {@link SignalRuleEngine} in the AI module. It supplies
 * the vulnerability-specific signal rules (exploit payload per sink kind, harmless-scalar penalty,
 * slice coverage, source strength) and the remediation text; the scoring-and-verdict logic is the
 * generic engine's.
 *
 * <p>This is where the AI foundation becomes IAST knowledge: the AI module knows "a subject scored
 * on signals", this knows "a SQL finding whose value is `' OR 1=1` is exploitable".
 */
public final class HeuristicTriageModel implements TriageModel {

  private final SignalRuleEngine engine;

  public HeuristicTriageModel() {
    this.engine = new SignalRuleEngine("heuristic", 0.50, 0.75, 0.45, rules());
  }

  @Override
  public String name() {
    return "heuristic";
  }

  @Override
  public boolean available() {
    return true;
  }

  @Override
  public TriageResult evaluate(TriageRequest request) {
    Decision d = engine.evaluate(toSubject(request));
    return new TriageResult(
        request.getRuleId(),
        toVerdict(d.getVerdict()),
        d.getConfidence(),
        d.isActionable(),
        d.getRationale(),
        Remediation.forSink(request.getSinkKind()),
        name());
  }

  /** IAST finding -> generic subject for the AI engine. */
  private static Subject toSubject(TriageRequest r) {
    java.util.Map<String, Object> signals = new java.util.LinkedHashMap<String, Object>();
    signals.put("kind", r.getKind() == null ? "" : r.getKind().name());
    signals.put("wholeValue", r.sliceCoversWholeValue());
    signals.put("source", r.getSource());
    return Subject.builder()
        .id(r.getRuleId())
        .category(r.getSinkKind())
        .description(r.getDescription())
        .payload(r.getArgument())
        .signals(signals)
        .build();
  }

  private static TriageResult.Verdict toVerdict(Verdict v) {
    switch (v) {
      case CONFIRMED: return TriageResult.Verdict.CONFIRMED;
      case SUSPICIOUS: return TriageResult.Verdict.SUSPICIOUS;
      default: return TriageResult.Verdict.FALSE_POSITIVE;
    }
  }

  /** The IAST signal rules, expressed against a generic subject. */
  private static List<SignalRuleEngine.SignalRule> rules() {
    List<SignalRuleEngine.SignalRule> rules = new ArrayList<SignalRuleEngine.SignalRule>();

    // IDOR: an un-sanitised request id at an object access is strong by construction.
    rules.add(new SimpleRule() {
      @Override public double weight(Subject s) { return isIdor(s) ? 0.30 : 0.0; }
      @Override public String reason(Subject s) {
        return isIdor(s) ? "request id reached an object access without an authorization check" : null;
      }
    });

    // Exploit payload in the value.
    rules.add(new SimpleRule() {
      @Override public double weight(Subject s) {
        return (!isIdor(s) && Payload.matches(s.getCategory(), s.getPayload())) ? 0.35 : 0.0;
      }
      @Override public String reason(Subject s) {
        return (!isIdor(s) && Payload.matches(s.getCategory(), s.getPayload()))
            ? "value carries a " + s.getCategory() + " payload" : null;
      }
    });

    // Harmless scalar penalty (not for IDOR: an id is expected to be a scalar).
    rules.add(new SimpleRule() {
      @Override public double weight(Subject s) {
        return (!isIdor(s) && Payload.isHarmlessScalar(s.getPayload())) ? -0.30 : 0.0;
      }
      @Override public String reason(Subject s) {
        return (!isIdor(s) && Payload.isHarmlessScalar(s.getPayload()))
            ? "value is a plain scalar, unlikely to drive this sink" : null;
      }
    });

    // Slice coverage.
    rules.add(new SimpleRule() {
      @Override public double weight(Subject s) {
        return Boolean.TRUE.equals(s.getSignals().get("wholeValue")) ? 0.10 : 0.0;
      }
      @Override public String reason(Subject s) {
        return Boolean.TRUE.equals(s.getSignals().get("wholeValue"))
            ? "taint covers the whole value" : null;
      }
    });

    // Source strength.
    rules.add(new SimpleRule() {
      @Override public double weight(Subject s) {
        String src = String.valueOf(s.getSignals().get("source"));
        if (src.startsWith("http.parameter:") || src.startsWith("http.cookie:")) return 0.10;
        if (src.startsWith("http.header:")) return 0.02;
        return 0.0;
      }
      @Override public String reason(Subject s) {
        String src = String.valueOf(s.getSignals().get("source"));
        if (src.startsWith("http.parameter:") || src.startsWith("http.cookie:")) return "source is direct request input";
        if (src.startsWith("http.header:")) return "source is a request header";
        return null;
      }
    });
    return rules;
  }

  private static boolean isIdor(Subject s) {
    return "IDOR".equals(String.valueOf(s.getSignals().get("kind")));
  }

  /** A no-penalty default so a rule can be written without repeating reason/weight boilerplate. */
  private abstract static class SimpleRule implements SignalRuleEngine.SignalRule {
  }
}
