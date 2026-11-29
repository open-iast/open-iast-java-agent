package com.github.java.sec.openiast.ai.llm;

/** The LLM client could not complete a call (unconfigured, network, timeout, empty reply). */
public class LlmException extends Exception {

  private static final long serialVersionUID = 1L;

  public LlmException(String message) {
    super(message);
  }

  public LlmException(String message, Throwable cause) {
    super(message, cause);
  }
}
