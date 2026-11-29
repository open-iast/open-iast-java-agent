package com.github.java.sec.openiast.triage;

/** A model could not produce a verdict; the pipeline falls back to another model. */
public class TriageException extends Exception {

  private static final long serialVersionUID = 1L;

  public TriageException(String message) {
    super(message);
  }

  public TriageException(String message, Throwable cause) {
    super(message, cause);
  }
}
