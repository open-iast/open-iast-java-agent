package com.github.java.sec.openiast.collector;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The console's ingest client: the agent side of the reporting channel.
 *
 * <p>Deliberately separate from the plugin so the wire shape is testable without the base's
 * class loader: the plugin feeds it JSON lines, it turns them into batches, and the flusher
 * thread posts them. Everything that can block on the network happens off the request thread.
 *
 * <p>The channel's contract with the console (see the console's ingest API):
 *
 * <ul>
 *   <li>One POST carries {@code batchId}, the agent's self-description ({@code agent} block),
 *       one batch of findings and, when present, the routes collected at class-load time.
 *   <li>A 2xx is the console's promise: the batch is on its pipeline and the agent may drop it.
 *       Anything else re-queues the batch at the head, so a console restart does not lose it.
 *   <li>The buffer is bounded in both findings and bytes. Past either bound the OLDEST findings
 *       are dropped — losing an old reminder of an outage is cheaper than an OOM inside the
 *       application's process — and the drop is counted so the next POST can report it.
 *   <li>A batch never exceeds the console's default {@code max-batch-size} (500 findings) or the
 *       body budget: a console that rejects an oversized batch would reject it forever, so the
 *       split happens here.
 *   <li>While the console is unreachable the buffered findings are spilled to a local spool file
 *       at shutdown and reloaded at the next start, so a restart mid-outage loses nothing.
 * </ul>
 */
final class CollectorRemote {

  /** The console's {@code open-iast.console.ingest.max-batch-size} default. */
  static final int MAX_BATCH_FINDINGS = 500;

  /**
   * The most findings one agent keeps while the console is unreachable.
   *
   * <p>A failed POST re-queues the batch, so a console that is down for a while would otherwise
   * grow the buffer without bound inside the application's process. Past the cap the OLDEST are
   * dropped: the newest findings are the ones an operator is about to look at.
   */
  static final int MAX_PENDING = 10_000;

  /** The byte bound: 10k findings with a capped argument still fit under ~32 MB. */
  static final int MAX_PENDING_BYTES = 32 * 1024 * 1024;

  /** Upper bound on one POST body; the console's own payload budget is far below this. */
  static final int MAX_BATCH_BYTES = 4 * 1024 * 1024;

  private final String url;
  private final String token;
  /** Where buffered findings survive a restart while the console is unreachable; null = memory only. */
  private final String spoolFile;

  private volatile String agentJson;

  private final ArrayDeque<String> pending = new ArrayDeque<String>();
  private final ArrayDeque<String> pendingRoutes = new ArrayDeque<String>();
  private int pendingBytes;
  private final AtomicLong droppedSinceLastReport = new AtomicLong();
  private final Object lock = new Object();

  CollectorRemote(String url, String token) {
    this(url, token, null);
  }

  CollectorRemote(String url, String token, String spoolFile) {
    this.url = url;
    this.token = token;
    this.spoolFile = spoolFile == null || spoolFile.trim().isEmpty() ? null : spoolFile.trim();
  }

  /** The {@code "agent":{...}} block of every batch; the plugin builds it from its config. */
  void setAgentJson(String agentJson) {
    this.agentJson = agentJson;
  }

  void add(String findingJson) {
    int bytes = findingJson == null ? 2 : findingJson.length();
    synchronized (lock) {
      pending.addLast(findingJson == null ? "{}" : findingJson);
      pendingBytes += bytes;
      while (pending.size() > MAX_PENDING || pendingBytes > MAX_PENDING_BYTES) {
        String oldest = pending.pollFirst();
        pendingBytes -= oldest == null ? 0 : oldest.length();
        droppedSinceLastReport.incrementAndGet();
      }
    }
  }

  void addRoute(String routeJson) {
    if (routeJson == null) {
      return;
    }
    synchronized (lock) {
      pendingRoutes.addLast(routeJson);
      if (pendingRoutes.size() > MAX_PENDING) {
        pendingRoutes.pollFirst();
      }
    }
  }

  /** Buffered routes not yet sent; a test asserts the collector's de-duplication on it. */
  int queuedRouteCount() {
    synchronized (lock) {
      return pendingRoutes.size();
    }
  }

  /** Buffered findings not yet acknowledged; a test asserts the bound on it. */
  int queuedFindingCount() {
    synchronized (lock) {
      return pending.size();
    }
  }

  long droppedSinceLastReport() {
    return droppedSinceLastReport.get();
  }

  /**
   * POST everything buffered, one batch per request, until the buffer is empty. Public so the
   * batch loop (and a test) can drive it without the flusher thread. On the first failed POST the
   * un-sent remainder is re-queued at the head and the exception propagates: the flusher retries
   * on its next tick.
   */
  void flush() throws IOException {
    while (true) {
      List<String> batch;
      List<String> routes;
      long dropped;
      synchronized (lock) {
        if (pending.isEmpty() && pendingRoutes.isEmpty()) {
          return;
        }
        batch = takeBatch();
        routes = new ArrayList<String>(pendingRoutes);
        dropped = droppedSinceLastReport.getAndSet(0);
      }
      try {
        post(batch, routes, dropped);
      } catch (IOException | RuntimeException e) {
        synchronized (lock) {
          for (int i = batch.size() - 1; i >= 0; i--) {
            pending.addFirst(batch.get(i));
            pendingBytes += batch.get(i).length();
          }
          droppedSinceLastReport.addAndGet(dropped);
          boundLocked();
        }
        throw e;
      }
      synchronized (lock) {
        // Only the routes this POST carried leave the buffer. A route the transformer collected
        // while the POST was in flight stays queued: clearing the whole deque would drop it, and
        // the collector's own `seen` set means it would never be re-added.
        for (int i = 0; i < routes.size(); i++) {
          pendingRoutes.pollFirst();
        }
      }
    }
  }

  /**
   * Take up to {@code MAX_BATCH_FINDINGS} findings and {@code MAX_BATCH_BYTES} from the head.
   * The first finding always goes, even alone over budget: a console that accepts one big
   * finding is better than a buffer stalled behind it.
   */
  private List<String> takeBatch() {
    List<String> batch = new ArrayList<String>(Math.min(MAX_BATCH_FINDINGS, pending.size()));
    int bytes = 0;
    while (!pending.isEmpty() && batch.size() < MAX_BATCH_FINDINGS) {
      String next = pending.peekFirst();
      int size = next.length();
      if (!batch.isEmpty() && bytes + size > MAX_BATCH_BYTES) {
        break;
      }
      batch.add(pending.pollFirst());
      pendingBytes -= size;
      bytes += size;
    }
    return batch;
  }

  /** A failed flush re-queues a batch; the retry buffer keeps the same bounds as the buffer. */
  private void boundLocked() {
    while (pending.size() > MAX_PENDING || pendingBytes > MAX_PENDING_BYTES) {
      String oldest = pending.pollFirst();
      if (oldest == null) {
        break;
      }
      pendingBytes -= oldest.length();
      droppedSinceLastReport.incrementAndGet();
    }
    if (pendingBytes < 0) {
      pendingBytes = 0;
    }
    while (pendingRoutes.size() > MAX_PENDING) {
      pendingRoutes.pollFirst();
    }
  }

  private void post(List<String> findings, List<String> routes, long dropped) throws IOException {
    StringBuilder body = new StringBuilder(256);
    body.append("{\"batchId\":\"collector-").append(System.currentTimeMillis()).append("\"");
    String agent = agentJson;
    if (agent != null && !agent.trim().isEmpty()) {
      body.append(",\"agent\":").append(agent);
    }
    body.append(",\"findings\":[").append(join(findings)).append(']');
    if (!routes.isEmpty()) {
      body.append(",\"routes\":[").append(join(routes)).append(']');
    }
    if (dropped > 0) {
      // The console adds this to the agent's dropped_total, so an operator sees the loss in the
      // UI instead of discovering it in the application's stderr.
      body.append(",\"dropped\":").append(dropped);
    }
    body.append('}');

    HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
    try {
      connection.setRequestMethod("POST");
      connection.setConnectTimeout(3000);
      connection.setReadTimeout(5000);
      connection.setDoOutput(true);
      connection.setRequestProperty("Content-Type", "application/json");
      connection.setRequestProperty("Authorization", "Bearer " + token);
      try (OutputStream out = connection.getOutputStream()) {
        out.write(body.toString().getBytes(StandardCharsets.UTF_8));
      }
      int code = connection.getResponseCode();
      if (code / 100 != 2) {
        throw new IOException("console answered HTTP " + code + " " + errorCode(connection));
      }
    } finally {
      connection.disconnect();
    }
  }

  /** The console's RFC 9457 {@code code}, for the log line; never throws, never a secret. */
  private static String errorCode(HttpURLConnection connection) {
    try {
      InputStream in = connection.getErrorStream();
      if (in == null) {
        return "";
      }
      java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
      byte[] chunk = new byte[256];
      int read;
      while ((read = in.read(chunk)) != -1 && buffer.size() < 512) {
        buffer.write(chunk, 0, read);
      }
      in.close();
      String text = new String(buffer.toByteArray(), StandardCharsets.UTF_8);
      int code = text.indexOf("\"code\":");
      if (code < 0) {
        return "";
      }
      String rest = text.substring(code + 7).trim();
      if (rest.startsWith("\"")) {
        int end = rest.indexOf('"', 1);
        return end > 0 ? rest.substring(0, end + 1) : rest;
      }
      return rest.length() > 32 ? rest.substring(0, 32) : rest;
    } catch (Throwable ignored) {
      return "";
    }
  }

  private static String join(List<String> parts) {
    StringBuilder out = new StringBuilder(parts.size() * 128);
    for (int i = 0; i < parts.size(); i++) {
      if (i > 0) {
        out.append(',');
      }
      out.append(parts.get(i));
    }
    return out.toString();
  }

  // --- spool: the buffer survives a restart while the console is unreachable -----------------

  /**
   * Spill the buffered findings and routes to the spool file. Called at shutdown: an application
   * redeploy in the middle of a console outage would otherwise lose the window the in-memory
   * buffer was holding. One entry per tab-separated line — {@code D\t<dropped>},
   * {@code F\t<json>} or {@code R\t<json>} — is a format a crash cannot half-write into
   * something unparseable: a truncated last line is skipped on reload.
   */
  void spill() {
    if (spoolFile == null) {
      return;
    }
    List<String> findings;
    List<String> routes;
    long dropped;
    synchronized (lock) {
      findings = new ArrayList<String>(pending);
      routes = new ArrayList<String>(pendingRoutes);
      dropped = droppedSinceLastReport.get();
    }
    if (findings.isEmpty() && routes.isEmpty()) {
      return;
    }
    try {
      Path spool = Paths.get(spoolFile);
      Path parent = spool.getParent();
      if (parent != null) {
        Files.createDirectories(parent);
      }
      StringBuilder out = new StringBuilder(findings.size() * 128);
      out.append("D\t").append(dropped).append('\n');
      for (String finding : findings) {
        out.append("F\t").append(finding.replace('\n', ' ')).append('\n');
      }
      for (String route : routes) {
        out.append("R\t").append(route.replace('\n', ' ')).append('\n');
      }
      Path tmp = spool.resolveSibling(String.valueOf(spool.getFileName()) + ".tmp");
      Files.write(tmp, out.toString().getBytes(StandardCharsets.UTF_8));
      Files.move(tmp, spool, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (Throwable e) {
      System.err.println("[open-iast-collector] could not spill the pending findings: " + e);
    }
  }

  /**
   * Load a spool file from a previous run and delete it. Called once at plugin start, before the
   * flusher begins, so the console receives the old window as normal batches. Never throws: a
   * corrupt spool is reported and discarded, never a reason to fail the agent.
   */
  void reload() {
    if (spoolFile == null) {
      return;
    }
    Path spool = Paths.get(spoolFile);
    if (!Files.isRegularFile(spool)) {
      return;
    }
    int loaded = 0;
    try {
      for (String line : Files.readAllLines(spool, StandardCharsets.UTF_8)) {
        if (line.length() < 3) {
          continue;
        }
        char tag = line.charAt(0);
        if (line.charAt(1) != '\t') {
          continue;
        }
        String value = line.substring(2);
        if (tag == 'D') {
          try {
            droppedSinceLastReport.addAndGet(Long.parseLong(value.trim()));
          } catch (NumberFormatException ignored) {
            // A garbage counter is not worth dropping the findings beside it.
          }
        } else if (tag == 'F') {
          synchronized (lock) {
            pending.addLast(value);
            pendingBytes += value.length();
          }
          loaded++;
        } else if (tag == 'R') {
          synchronized (lock) {
            pendingRoutes.addLast(value);
          }
        }
      }
      synchronized (lock) {
        boundLocked();
      }
      Files.deleteIfExists(spool);
      if (loaded > 0) {
        System.err.println("[open-iast-collector] reloaded " + loaded
            + " findings spooled while the console was unreachable");
      }
    } catch (Throwable e) {
      System.err.println("[open-iast-collector] could not reload the spooled findings: " + e);
      try {
        Files.deleteIfExists(spool);
      } catch (Throwable ignored) {
        // A corrupt spool that cannot even be removed is not worth a second complaint.
      }
    }
  }
}
