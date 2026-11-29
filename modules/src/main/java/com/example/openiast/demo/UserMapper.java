package com.example.openiast.demo;

import java.util.HashMap;
import java.util.Map;

/**
 * A stand-in for the mappers / DTO copiers every real app has: it takes a request value and
 * returns a value carrying the same data, but as a different object. The base's JDK-string engine
 * cannot see into an application method, so without a propagator rule the taint would stop here —
 * the rule says "argument 0 flows to the return value", and the engine carries it on.
 */
public final class UserMapper {

  private UserMapper() {}

  /** Returns a display name built from {@code raw}; the result is a fresh object, not {@code raw}. */
  public static String toDisplayName(String raw) {
    if (raw == null) {
      return null;
    }
    Map<String, String> scratch = new HashMap<String, String>();
    scratch.put("name", raw);
    // Re-build from the value so the returned object is not identical to the argument; only a
    // propagator rule tells the engine the data flowed.
    return new String(scratch.get("name").toCharArray());
  }
}
