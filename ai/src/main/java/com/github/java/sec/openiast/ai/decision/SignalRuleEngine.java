package com.github.java.sec.openiast.ai.decision;

import java.util.ArrayList;
import java.util.List;

/**
 * A deterministic decision engine built from feature-supplied {@link SignalRule}s. It scores a
 * subject on the signals its rules recognise and maps the total to a {@link Verdict} — the JEV
 * "discriminator" idea reduced to auditable, reproducible rules over a subject's signals. No
 * network, no training corpus.
 *
 * <p>This engine is generic: the AI module knows nothing about vulnerabilities. The feature that
 * owns a decision domain (triage, say) hands in its rules, base score and thresholds.
 */
public final class SignalRuleEngine implements DecisionEngine {

  /** One rule: when its predicate matches a subject, it contributes {@code weight} and a reason. */
  public interface SignalRule {
    /**
     * @return the weight to add (or a negative penalty), or 0 when the rule does not apply
     */
    double weight(Subject subject);

    /** A short reason recorded when the rule fires, or null when it does not. */
    String reason(Subject subject);
  }

  private final String name;
  private final double baseScore;
  private final double confirmedAt;
  private final double suspiciousAt;
  private final List<SignalRule> rules;

  public SignalRuleEngine(
      String name, double baseScore, double confirmedAt, double suspiciousAt, List<SignalRule> rules) {
    this.name = name;
    this.baseScore = baseScore;
    this.confirmedAt = confirmedAt;
    this.suspiciousAt = suspiciousAt;
    this.rules = rules == null ? java.util.Collections.<SignalRule>emptyList() : rules;
  }

  @Override
  public String name() {
    return name;
  }

  @Override
  public boolean available() {
    return true;
  }

  @Override
  public Decision evaluate(Subject subject) {
    double score = baseScore;
    List<String> reasons = new ArrayList<String>();
    for (SignalRule rule : rules) {
      double w = rule.weight(subject);
      if (w != 0.0) {
        score += w;
        String reason = rule.reason(subject);
        if (reason != null) {
          reasons.add(reason);
        }
      }
    }
    Verdict verdict;
    if (score >= confirmedAt) {
      verdict = Verdict.CONFIRMED;
    } else if (score >= suspiciousAt) {
      verdict = Verdict.SUSPICIOUS;
    } else {
      verdict = Verdict.FALSE_POSITIVE;
    }
    String rationale = reasons.isEmpty() ? "no signal fired" : String.join("; ", reasons);
    return new Decision(
        subject.getId(), verdict, score, verdict != Verdict.FALSE_POSITIVE, rationale, null, name);
  }
}
