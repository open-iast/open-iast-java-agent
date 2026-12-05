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

  /** One POST for everything buffered; a failure keeps the batch for the next attempt. */
  void flush() throws IOException {
    List<String> batch;
    synchronized (lock) {
      if (pending.isEmpty()) {
        return;
      }
      batch = new ArrayList<>(pending);
      pending.clear();
    }
    String body =
        "{\"batchId\":\"collector-" + System.currentTimeMillis() + "\",\"findings\":["
            + String.join(",", batch)
            + "]}";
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
        pending.addAll(0, batch);
      }
      throw e;
    } finally {
      connection.disconnect();
    }
  }
}
