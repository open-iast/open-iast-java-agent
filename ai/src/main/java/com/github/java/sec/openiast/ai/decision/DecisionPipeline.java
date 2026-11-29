package com.github.java.sec.openiast.ai.decision;

import java.util.ArrayList;
import java.util.List;

/**
 * Runs engines in order: the first available engine that produces a decision wins; an engine that
 * throws or is unavailable is skipped to the next. The last engine should always be deterministic
 * (a {@link SignalRuleEngine}), so a pipeline always yields a judgement.
 */
public final class DecisionPipeline {

  private final List<DecisionEngine> engines;

  public DecisionPipeline(List<DecisionEngine> engines) {
    this.engines = engines == null
        ? java.util.Collections.<DecisionEngine>emptyList()
        : new ArrayList<DecisionEngine>(engines);
  }

  public DecisionPipeline(DecisionEngine... engines) {
    this(java.util.Arrays.asList(engines));
  }

  /** The first engine that can decide, else the deterministic floor (throws only if none can). */
  public Decision evaluate(Subject subject) throws DecisionException {
    for (DecisionEngine engine : engines) {
      if (engine == null || !engine.available()) {
        continue;
      }
      try {
        Decision decision = engine.evaluate(subject);
        if (decision != null) {
          return decision;
        }
      } catch (DecisionException ignored) {
        // fall through to the next engine
      } catch (RuntimeException ignored) {
        // an engine bug must not lose the judgement
      }
    }
    throw new DecisionException("no engine could decide subject " + subject.getId());
  }

  public List<DecisionEngine> engines() {
    return new ArrayList<DecisionEngine>(engines);
  }
}
