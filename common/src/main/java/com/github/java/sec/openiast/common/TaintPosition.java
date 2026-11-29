package com.github.java.sec.openiast.common;

import java.util.ArrayList;
import java.util.List;

/**
 * Where taint sits inside a method call, named the way a rule can express it: the object itself
 * ({@link #OBJECT}), the return value ({@link #RETURN}), or a zero-based parameter
 * ({@link #parameter(int)}).
 *
 * <p>The base's taint engine tags values, not call slots; a rule has to say <em>which</em> slot a
 * sink reads or a source writes. A bare boolean "the argument is tainted" cannot say "only the
 * second parameter" or "the {@code this} object", and that precision is what HXSecurity's
 * {@code TaintPosition} (its {@code O}/{@code R}/{@code P<n>} language) gives a rule. This is the
 * product's equivalent.
 *
 * <p>A rule may list several positions in order; the first one that carries taint wins, so a sink
 * that reads several arguments reports the earliest one the rule named.
 *
 * <p>{@code PARAM n} is zero-based (Java's parameter order), unlike HXSecurity's one-based
 * {@code P<n>}; the YAML form {@code arguments: [1]} keeps the zero-based meaning it has always
 * had.
 */
public final class TaintPosition {

  /** The receiver ({@code this}) of an instance method. Not meaningful on a static method. */
  public static final String OBJECT = "O";

  /** The method's return value. Only meaningful for a source/propagator/validator, not a sink. */
  public static final String RETURN = "R";

  private final String value;
  private final int parameterIndex; // -1 when not a parameter

  private TaintPosition(String value, int parameterIndex) {
    this.value = value;
    this.parameterIndex = parameterIndex;
  }

  /** The {@code this} object. */
  public static TaintPosition object() {
    return new TaintPosition(OBJECT, -1);
  }

  /** The return value. */
  public static TaintPosition returnValue() {
    return new TaintPosition(RETURN, -1);
  }

  /** A zero-based parameter. */
  public static TaintPosition parameter(int index) {
    if (index < 0) {
      throw new IllegalArgumentException("parameter index must be >= 0: " + index);
    }
    return new TaintPosition("P" + index, index);
  }

  /**
   * Parses a position token: {@code O}, {@code R}, or {@code P0}/{@code P1}/… (zero-based). A bare
   * integer {@code "1"} is also accepted as a zero-based parameter, so the existing
   * {@code arguments: [1]} form maps straight onto {@link #parameter(int)}.
   */
  public static TaintPosition parse(String token) {
    if (token == null) {
      throw new IllegalArgumentException("position is null");
    }
    String trimmed = token.trim();
    if (trimmed.isEmpty()) {
      throw new IllegalArgumentException("position is empty");
    }
    if (OBJECT.equalsIgnoreCase(trimmed)) {
      return object();
    }
    if (RETURN.equalsIgnoreCase(trimmed)) {
      return returnValue();
    }
    String digits = trimmed;
    if (trimmed.regionMatches(true, 0, "P", 0, 1)) {
      digits = trimmed.substring(1).trim();
    }
    try {
      return parameter(Integer.parseInt(digits));
    } catch (NumberFormatException e) {
      throw new IllegalArgumentException("invalid position: " + token + " (" + e.getMessage() + ")");
    }
  }

  /** Parses a comma-separated / bracket list, e.g. {@code "[P0, R]"} or {@code "P1, P2"}. */
  public static List<TaintPosition> parseList(String raw) {
    List<TaintPosition> positions = new ArrayList<TaintPosition>();
    if (raw == null) {
      return positions;
    }
    String text = raw.trim();
    if (text.startsWith("[")) {
      text = text.substring(1);
    }
    if (text.endsWith("]")) {
      text = text.substring(0, text.length() - 1);
    }
    for (String token : text.split(",")) {
      if (!token.trim().isEmpty()) {
        positions.add(parse(token));
      }
    }
    return positions;
  }

  public boolean isObject() {
    return parameterIndex < 0 && OBJECT.equals(value);
  }

  public boolean isReturn() {
    return parameterIndex < 0 && RETURN.equals(value);
  }

  public boolean isParameter() {
    return parameterIndex >= 0;
  }

  public int getParameterIndex() {
    return parameterIndex;
  }

  /** The canonical token ({@code O}, {@code R}, {@code P<n>}). */
  public String value() {
    return value;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof TaintPosition)) {
      return false;
    }
    return value.equals(((TaintPosition) other).value);
  }

  @Override
  public int hashCode() {
    return value.hashCode();
  }

  @Override
  public String toString() {
    return value;
  }
}
