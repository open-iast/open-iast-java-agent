package com.github.java.sec.openiast.ai.decision;

/** An engine could not produce a decision; the pipeline falls back to the next engine. */
public class DecisionException extends Exception {

  private static final long serialVersionUID = 1L;

  public DecisionException(String message) {
    super(message);
  }

  public DecisionException(String message, Throwable cause) {
    super(message, cause);
  }
}
