package com.example.openiast.demo;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/** The demo's database: an in-memory H2 schema and a deliberately unsanitised query. */
public final class Database {

  private static final String URL = "jdbc:h2:mem:openiast-demo;DB_CLOSE_DELAY=-1";

  private Database() {}

  public static Connection connect() throws SQLException {
    return DriverManager.getConnection(URL, "sa", "");
  }

  /** Creates the tables and one row, once at startup. */
  public static void bootstrap() {
    try (Connection connection = connect()) {
      connection.createStatement().execute("CREATE TABLE IF NOT EXISTS users (id INT, name VARCHAR(200))");
      connection.createStatement().execute("INSERT INTO users VALUES (1, 'admin')");
    } catch (SQLException e) {
      throw new IllegalStateException("could not bootstrap H2", e);
    }
  }

  /**
   * A SQL injection, on purpose: {@code name} is concatenated into the statement. The IAST plugin
   * should see it tainted by the servlet plugin's parameter capture and report a finding when the
   * statement reaches the JDBC sink.
   */
  public static String findUser(String name) throws SQLException {
    try (Connection connection = connect()) {
      String sql = "SELECT id, name FROM users WHERE name = '" + name + "'";
      java.sql.Statement statement = connection.createStatement();
      java.sql.ResultSet result = statement.executeQuery(sql);
      StringBuilder out = new StringBuilder();
      while (result.next()) {
        out.append(result.getInt(1)).append(':').append(result.getString(2)).append('\n');
      }
      return out.toString();
    }
  }
}
