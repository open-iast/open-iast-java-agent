package com.github.java.sec.openiast.ai.decision;

/** What a judgement concluded — a three-way verdict shared by every AI decision. */
public enum Verdict {
  /** A real, actionable item — report it. */
  CONFIRMED,
  /** Plausible but unproven — report with lower confidence, keep for review. */
  SUSPICIOUS,
  /** Reported input does not lead to the dangerous outcome — suppress. */
  FALSE_POSITIVE
}
