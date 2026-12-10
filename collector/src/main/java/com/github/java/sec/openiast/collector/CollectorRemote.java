package com.github.java.sec.openiast.collector;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * The console's ingest client. Deliberately separate from the plugin so the wire shape is
 * testable without the base's class loader: the plugin feeds it JSON lines, it turns them into
 * one batch.
 */
final class CollectorRemote {

  private final String url;
  private final String token;
  private final List<String> pending = new ArrayList<>();
  /** Routes the route collector saw. A route is static metadata, not per-request evidence. */
  private final List<String> pendingRoutes = new ArrayList<>();
  private final Object lock = new Object();

  CollectorRemote(String url, String token) {
    this.url = url;
    this.token = token;
  }

  void add(String findingJson) {
    synchronized (lock) {
      pending.add(findingJson);
    }
  }

  void addRoute(String routeJson) {
    synchronized (lock) {
      pendingRoutes.add(routeJson);
    }
  }

  /** Buffered routes not yet sent; a test asserts the collector's de-duplication on it. */
  int queuedRouteCount() {
    synchronized (lock) {
      return pendingRoutes.size();
    }
  }

  /**
   * One POST for everything buffered; a failure keeps the batch for the next attempt. The
   * {@code routes[]} block is only included when there is something to send, so a console
   * that predates it never sees an unexpected field.
   */
  void flush() throws IOException {
    List<String> findings;
    List<String> routes;
    synchronized (lock) {
      if (pending.isEmpty() && pendingRoutes.isEmpty()) {
        return;
      }
      findings = new ArrayList<>(pending);
      routes = new ArrayList<>(pendingRoutes);
      pending.clear();
      pendingRoutes.clear();
    }
    String body =
        "{\"batchId\":\"collector-" + System.currentTimeMillis() + "\",\"findings\":["
            + String.join(",", findings)
            + "]"
            + (routes.isEmpty() ? "" : ",\"routes\":[" + String.join(",", routes) + "]");
    HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
    try {
      connection.setRequestMethod("POST");
      connection.setConnectTimeout(3000);
      connection.setReadTimeout(5000);
      connection.setDoOutput(true);
      connection.setRequestProperty("Content-Type", "application/json");
      connection.setRequestProperty("Authorization", "Bearer " + token);
      try (java.io.OutputStream out = connection.getOutputStream()) {
        out.write(body.getBytes(StandardCharsets.UTF_8));
      }
      if (connection.getResponseCode() / 100 != 2) {
        throw new IOException("console answered HTTP " + connection.getResponseCode());
      }
    } catch (IOException | RuntimeException e) {
      synchronized (lock) {
        pending.addAll(0, findings);
        pendingRoutes.addAll(0, routes);
      }
      throw e;
    } finally {
      connection.disconnect();
    }
  }
}
