package com.github.java.sec.openiast.triage;

import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import java.util.ArrayList;
import java.util.List;

/**
 * A deterministic, offline decision model. It scores a finding on the signals an experienced
 * reviewer uses, keyed by sink kind: does the value carry that sink's typical payload, is it a
 * plain number/identifier the sink cannot be driven by, does the attacker control the whole value,
 * how strong is the source. No network, no training corpus — reproducible and auditable, which is
 * the JEV "discriminator" idea reduced to rules over a taint flow.
 *
 * <p>The output is a {@link TriageResult}: verdict, confidence, the signals that fired (rationale),
 * and the standard remediation for that vulnerability class.
 */
public final class HeuristicTriageModel implements TriageModel {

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
    List<String> signals = new ArrayList<String>();
    double score = baseScore(request.getKind(), signals);

    String sink = request.getSinkKind() == null ? "" : request.getSinkKind();

    // 1. Does the value carry the sink's typical payload?
    boolean idor = request.getKind() == com.github.java.sec.openiast.common.RuleKind.IDOR;
    if (idor) {
      // An IDOR's id is expected to be a scalar; the value shape is irrelevant to the judgement
      // (the missing authorization check is what makes it a bug). Keep the base confidence.
    } else if (Payload.matches(sink, request.getArgument())) {
      score += 0.35;
      signals.add("value carries a " + sink + " payload");
    } else if (Payload.isHarmlessScalar(request.getArgument())) {
      score -= 0.30;
      signals.add("value is a plain scalar, unlikely to drive this sink");
    }

    // 2. Does the attacker control the whole value?
    if (request.sliceCoversWholeValue()) {
      score += 0.10;
      signals.add("taint covers the whole value");
    } else {
      signals.add("taint covers only a slice of the value");
    }

    // 3. Source strength: a request parameter/header is attacker data; a header like Host is noise.
    String source = request.getSource() == null ? "" : request.getSource();
    if (source.startsWith("http.parameter:") || source.startsWith("http.cookie:")) {
      score += 0.10;
      signals.add("source is direct request input");
    } else if (source.startsWith("http.header:")) {
      score += 0.02;
      signals.add("source is a request header");
    }

    // 4. IDOR rests on the missing check, not on the value shape; keep its base confidence.
    TriageResult.Verdict verdict;
    if (score >= 0.75) {
      verdict = TriageResult.Verdict.CONFIRMED;
    } else if (score >= 0.45) {
      verdict = TriageResult.Verdict.SUSPICIOUS;
    } else {
      verdict = TriageResult.Verdict.FALSE_POSITIVE;
    }
    boolean exploitable = verdict != TriageResult.Verdict.FALSE_POSITIVE;
    return new TriageResult(
        request.getRuleId(),
        verdict,
        score,
        exploitable,
        String.join("; ", signals),
        Remediation.forSink(sink),
        name());
  }

  private static double baseScore(com.github.java.sec.openiast.common.RuleKind kind, List<String> signals) {
    if (kind == com.github.java.sec.openiast.common.RuleKind.IDOR) {
      // An un-sanitised request id reaching an object access is a strong IDOR by construction.
      signals.add("request id reached an object access without an authorization check");
      return 0.80;
    }
    // A tainted value reaching a sink is a plausible injection before content is considered.
    return 0.50;
  }
}
