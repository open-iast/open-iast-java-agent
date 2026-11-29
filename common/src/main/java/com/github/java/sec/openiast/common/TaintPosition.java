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

  /** A named field, written as {@code F:name}; the value of that field on the receiver or target. */
  public static final String FIELD_PREFIX = "F:";

  private final String value;
  private final int parameterIndex; // -1 when not a parameter
  private final String fieldName; // non-null only for an F: field position

  private TaintPosition(String value, int parameterIndex) {
    this(value, parameterIndex, null);
  }

  private TaintPosition(String value, int parameterIndex, String fieldName) {
    this.value = value;
    this.parameterIndex = parameterIndex;
    this.fieldName = fieldName;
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

  /** A named field on the receiver: {@code F:name}. */
  public static TaintPosition field(String name) {
    if (name == null || name.trim().isEmpty()) {
      throw new IllegalArgumentException("field name is empty");
    }
    return new TaintPosition(FIELD_PREFIX + name.trim(), -1, name.trim());
  }

  /**
   * Parses a position token: {@code O}, {@code R}, {@code P0}/{@code P1}/… (zero-based), or
   * {@code F:fieldName}. A bare integer {@code "1"} is accepted as a zero-based parameter, so the
   * legacy {@code arguments: [1]} form maps onto {@link #parameter(int)}.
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
    if (trimmed.regionMatches(true, 0, FIELD_PREFIX, 0, FIELD_PREFIX.length())) {
      return field(trimmed.substring(FIELD_PREFIX.length()));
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

  /** Whether this is a named field ({@code F:name}). */
  public boolean isField() {
    return fieldName != null;
  }

  /** The field name when {@link #isField()}, else null. */
  public String getFieldName() {
    return fieldName;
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
