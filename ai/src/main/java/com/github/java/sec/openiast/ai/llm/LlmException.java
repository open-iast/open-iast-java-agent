package com.github.java.sec.openiast.ai.llm;

/** The LLM client could not complete a call (unconfigured, network, timeout, empty reply). */
public class LlmException extends Exception {

  private static final long serialVersionUID = 1L;

  private final boolean retryable;

  public LlmException(String message) {
    this(message, false, null);
  }

  public LlmException(String message, Throwable cause) {
    this(message, false, cause);
  }

  public LlmException(String message, boolean retryable) {
    this(message, retryable, null);
  }

  public LlmException(String message, boolean retryable, Throwable cause) {
    super(message, cause);
    this.retryable = retryable;
  }

  /**
   * Whether trying again could plausibly succeed: a timeout/IO failure, a 5xx, a 429, or a reply
   * the provider cut short. A 4xx (bad key, bad request) will not improve by repeating it.
   */
  public boolean isRetryable() {
    return retryable;
  }
}
