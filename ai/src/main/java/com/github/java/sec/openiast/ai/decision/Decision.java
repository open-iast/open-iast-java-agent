package com.github.java.sec.openiast.ai.decision;

/** The judgement one engine returns for one subject. Field names are feature-neutral. */
public final class Decision {

  private final String subjectId;
  private final Verdict verdict;
  private final double confidence; // [0,1]
  private final boolean actionable;
  private final String rationale;
  private final String remediation;
  private final String engine;

  public Decision(
      String subjectId, Verdict verdict, double confidence, boolean actionable,
      String rationale, String remediation, String engine) {
    this.subjectId = subjectId;
    this.verdict = verdict;
    this.confidence = clamp(confidence);
    this.actionable = actionable;
    this.rationale = rationale;
    this.remediation = remediation;
    this.engine = engine;
  }

  public String getSubjectId() { return subjectId; }
  public Verdict getVerdict() { return verdict; }
  public double getConfidence() { return confidence; }
  public boolean isActionable() { return actionable; }
  public String getRationale() { return rationale; }
  public String getRemediation() { return remediation; }
  public String getEngine() { return engine; }

  private static double clamp(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
  }
}
