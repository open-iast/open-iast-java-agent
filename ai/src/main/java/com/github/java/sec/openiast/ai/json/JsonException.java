package com.github.java.sec.openiast.ai.json;

/** The model's reply was not valid JSON (or not the shape a feature expected). */
public class JsonException extends Exception {

  private static final long serialVersionUID = 1L;

  public JsonException(String message) {
    super(message);
  }

  public JsonException(String message, Throwable cause) {
    super(message, cause);
  }
}
