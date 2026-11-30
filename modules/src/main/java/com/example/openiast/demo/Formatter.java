package com.example.openiast.demo;

/**
 * Demonstrates a deformation boundary the JDK-string engine used to lose: a value rendered through
 * {@code String.format} into a SQL-like string. Before the format advice, the mark stopped at the
 * call and the sink never fired; now the whole formatted result inherits the source.
 */
public final class Formatter {

  private Formatter() {}

  /** Builds a query with a format template; {@code value} is the attacker text. */
  public static String query(String value) {
    // The template is a query the DB can actually run against the demo's users(id, name) table;
    // the attacker value is the whole WHERE expression.
    return String.format("SELECT id, name FROM users WHERE %s", value);
  }

  /** Splits a comma list and takes the first piece (a piece whose taint must survive). */
  public static String firstToken(String value) {
    String[] pieces = value.split(",");
    return pieces.length == 0 ? "" : pieces[0];
  }
}
