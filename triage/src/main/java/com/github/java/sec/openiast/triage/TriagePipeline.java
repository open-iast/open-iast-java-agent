package com.github.java.sec.openiast.triage;

import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;

/**
 * Runs the configured models over a finding: try the primary, fall back to the heuristic model
 * when the primary is unavailable or throws. The heuristic model is always the floor, so triage
 * never silently produces nothing.
 */
public final class TriagePipeline {

  private final TriageModel primary;
  private final HeuristicTriageModel fallback;

  public TriagePipeline(TriageModel primary) {
    this.primary = primary;
    this.fallback = new HeuristicTriageModel();
  }

  /** Judge a finding: the primary model, else the heuristic floor. */
  public TriageResult evaluate(TriageRequest request) {
    if (primary != null && primary.available()) {
      try {
        return primary.evaluate(request);
      } catch (TriageException ignored) {
        // fall through to the heuristic floor
      } catch (RuntimeException ignored) {
        // a model bug must not lose the finding's triage
      }
    }
    return fallback.evaluate(request);
  }
}
