package com.example.openiast.springdemo;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * An H2 schema with the same deliberately unsanitised query the servlet demo uses, so the Spring
 * fixture exercises the same JDBC sink the base's jdbc plugin observes.
 */
final class OrdersDao {

    private static final String URL = "jdbc:h2:mem:openiast-spring;DB_CLOSE_DELAY=-1";

    private OrdersDao() {}

    /**
     * Creates the schema and its single row. Idempotent: the in-memory database outlives one call
     * ({@code DB_CLOSE_DELAY=-1}), and both the fixture's {@code main} and its tests bootstrap it,
     * so the insert must not accumulate duplicate rows the whitelist assertion would then see.
     */
    static void bootstrap() throws SQLException {
        try (Connection connection = DriverManager.getConnection(URL, "sa", "")) {
            Statement statement = connection.createStatement();
            statement.execute("CREATE TABLE IF NOT EXISTS orders (id VARCHAR(64), item VARCHAR(128))");
            statement.execute("DELETE FROM orders");
            statement.execute("INSERT INTO orders VALUES ('42', 'book')");
        }
    }

    /**
     * SQL injection on purpose: {@code id} is concatenated into the statement. Nothing on this
     * path sanitises it, so a request value that reaches here is attacker data inside a query —
     * exactly the flow the JDBC and taint advice are meant to catch.
     */
    static String findOrder(String id) throws SQLException {
        try (Connection connection = DriverManager.getConnection(URL, "sa", "")) {
            String sql = "SELECT item FROM orders WHERE id = '" + id + "'";
            Statement statement = connection.createStatement();
            ResultSet result = statement.executeQuery(sql);
            StringBuilder out = new StringBuilder();
            while (result.next()) {
                out.append(result.getString(1)).append('\n');
            }
            return out.toString();
        }
    }
}
