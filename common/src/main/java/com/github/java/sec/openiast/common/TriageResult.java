package com.github.java.sec.openiast.common;

/**
 * The triage layer's answer for one finding: is this flow actually exploitable, how sure, why, and
 * how to fix it. This is the product judgement on top of the engine's taint fact.
 */
public final class TriageResult {

  /** What the model concluded about the finding. */
  public enum Verdict {
    /** A real, exploitable flow — report it. */
    CONFIRMED,
    /** Plausible but unproven — report with a lower confidence, keep for review. */
    SUSPICIOUS,
    /** The taint reached the sink but cannot be exploited — suppress. */
    FALSE_POSITIVE
  }

  private final String ruleId;
  private final Verdict verdict;
  private final double confidence; // [0,1]
  private final boolean exploitable;
  private final String rationale;
  private final String remediation;
  private final String model;

  public TriageResult(
      String ruleId, Verdict verdict, double confidence, boolean exploitable,
      String rationale, String remediation, String model) {
    this.ruleId = ruleId;
    this.verdict = verdict;
    this.confidence = clamp(confidence);
    this.exploitable = exploitable;
    this.rationale = rationale;
    this.remediation = remediation;
    this.model = model;
  }

  public String getRuleId() {
    return ruleId;
  }

  public Verdict getVerdict() {
    return verdict;
  }

  public double getConfidence() {
    return confidence;
  }

  public boolean isExploitable() {
    return exploitable;
  }

  public String getRationale() {
    return rationale;
  }

  public String getRemediation() {
    return remediation;
  }

  public String getModel() {
    return model;
  }

  public String toJson() {
    StringBuilder out = new StringBuilder(256);
    out.append('{');
    out.append("\"ruleId\":").append(jsonString(ruleId)).append(',');
    out.append("\"verdict\":\"").append(verdict.name()).append("\",");
    out.append("\"confidence\":").append(String.format(java.util.Locale.ROOT, "%.2f", confidence)).append(',');
    out.append("\"exploitable\":").append(exploitable).append(',');
    out.append("\"rationale\":").append(jsonString(rationale)).append(',');
    out.append("\"remediation\":").append(jsonString(remediation)).append(',');
    out.append("\"model\":").append(jsonString(model));
    out.append('}');
    return out.toString();
  }

  private static double clamp(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
  }

  private static String jsonString(String s) {
    if (s == null) {
      return "null";
    }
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
