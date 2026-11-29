package com.github.java.sec.openiast.ai.decision;

/**
 * An engine that judges a {@link Subject}. Two kinds ship in the AI module: a deterministic
 * {@link SignalRuleEngine} (feature-supplied score rules — the JEV "discriminator" made auditable)
 * and an {@link com.github.java.sec.openiast.ai.decision.llm.LlmDecisionEngine} (a language-model
 * judgement). A future feature can add its own engine; {@link DecisionPipeline} tries engines in
 * order and falls back, so a judgement is always produced.
 */
public interface DecisionEngine {

  /** A stable name recorded on every {@link Decision} this engine produces. */
  String name();

  /** Whether this engine can run right now (an LLM engine with no key is not available). */
  boolean available();

  /**
   * Judge a subject. May be slow (an LLM call) — callers run it off the request thread.
   *
   * @throws DecisionException when the engine cannot produce a verdict (the pipeline falls back)
   */
  Decision evaluate(Subject subject) throws DecisionException;
}
