package com.github.java.sec.openiast.triage;

import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;

/**
 * A decision model for the triage layer. The taint engine says a flow exists; a model says whether
 * it is worth reporting (exploitable, confidence, why, how to fix).
 *
 * <p>Two kinds ship: a deterministic {@link HeuristicTriageModel} (offline, auditable — the JEV-like
 * "discriminator" idea reduced to signals over a taint flow) and an {@link LlmTriageModel} (calls a
 * chat-completions endpoint for a language-model judgement). The pipeline falls back from one to
 * the other when the model is unavailable or throws.
 */
public interface TriageModel {

  /** A stable name recorded on every result this model produces. */
  String name();

  /** Whether this model can run right now (an LLM with no key is not available). */
  boolean available();

  /**
   * Judge a finding. May be slow (an LLM call) — the pipeline calls it on a background thread,
   * never on the request thread.
   *
   * @param request the finding's context
   * @return the judgement
   * @throws TriageException when the model cannot produce a verdict (the pipeline then falls back)
   */
  TriageResult evaluate(TriageRequest request) throws TriageException;
}
