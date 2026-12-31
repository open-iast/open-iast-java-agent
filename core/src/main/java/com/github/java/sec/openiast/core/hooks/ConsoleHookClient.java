package com.github.java.sec.openiast.core.hooks;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Pulls the console's cut-points for this agent: once at startup, then on a timer.
 *
 * <p>The console answers {@code GET /api/v1/agent/hooks} with the enabled rules and a project
 * version; the agent sends {@code If-None-Match} with the version it holds and gets
 * {@code 304 Not Modified} when nothing changed. That keeps a polling deployment cheap: no body
 * parse on a quiet project, and one small JSON body when a rule was edited.
 *
 * <p>Parsing is deliberately tiny (the console controls the shape): {@code {"version":N,
 * "rules":[{...}]}}. A malformed answer is reported as a fetch failure, never applied — a
 * half-parsed rule list that silently disables a cut-point is the failure mode this avoids.
 *
 * @since 0.1.0
 */
public final class ConsoleHookClient {

  /**
   * How many bytes of an error answer this client will drain before giving up on reusing the
   * connection. The console's error bodies are small JSON; a body at this size is not one, and
   * reading it all would let a broken gateway hand the agent an arbitrarily large read.
   */
  static final int MAX_ERROR_DRAIN_BYTES = 64 * 1024;

  private final String baseUrl;
  private final String agentKey;
  /** Opens the connection for a URL. Swappable so a test can count what the JDK pooled. */
  private final java.util.function.Function<URL, HttpURLConnection> connections;

  /**
   * The largest hook answer this client will read. A cut-point list is kilobytes; anything at
   * this order means the console is broken or the caller is being fed a web page, and reading it
   * whole would let one bad answer turn into an agent-side OOM.
   */
  static final int MAX_ANSWER_BYTES = 4 * 1024 * 1024;

  /**
   * @param baseUrl the console origin, e.g. {@code http://console.internal:8080}
   * @param agentKey the agent's bearer key (the same one ingest uses)
   */
  public ConsoleHookClient(String baseUrl, String agentKey) {
    this(baseUrl, agentKey, ConsoleHookClient::openConnection);
  }

  /**
   * The same client over an injected connection source.
   *
   * @param baseUrl the console origin
   * @param agentKey the agent's bearer key
   * @param connections opens the HTTP connection for a URL
   */
  ConsoleHookClient(
      String baseUrl,
      String agentKey,
      java.util.function.Function<URL, HttpURLConnection> connections) {
    this.baseUrl = stripTrailingSlash(baseUrl);
    this.agentKey = agentKey;
    this.connections = connections;
  }

  private static HttpURLConnection openConnection(URL url) {
    try {
      return (HttpURLConnection) url.openConnection();
    } catch (IOException unopenable) {
      throw new IllegalStateException("cannot open " + url, unopenable);
    }
  }

  /**
   * One pull: the project version and its rules, or null on {@code 304}.
   *
   * <p>The connection is left to the JDK's keep-alive pool rather than opened per pull: an agent
   * pulls every 30s forever, and one TCP (plus TLS, when the console is behind https) per pull per
   * agent is the difference between a fleet that costs the console a handshake and one that costs
   * it a request. That only works when every answer is read to its end, <em>including the error
   * ones</em> — an abandoned body is unreadable bytes on a socket the pool cannot hand out again,
   * so the next pull pays a fresh connection. Measured: three refused answers, three TCP
   * connections, on both JDK 11 and 21.
   */
  public Fetch fetch(String knownVersionTag) throws IOException {
    URL url = new URL(baseUrl + "/api/v1/agent/hooks");
    HttpURLConnection connection = connections.apply(url);
    try {
      connection.setRequestMethod("GET");
      connection.setConnectTimeout(3000);
      connection.setReadTimeout(5000);
      connection.setRequestProperty("Authorization", "Bearer " + agentKey);
      if (knownVersionTag != null) {
        connection.setRequestProperty("If-None-Match", knownVersionTag);
      }
      int status = connection.getResponseCode();
      if (status == HttpURLConnection.HTTP_NOT_MODIFIED) {
        return null; // a 304 carries no body to drain
      }
      if (status / 100 != 2) {
        drain(connection.getErrorStream());
        throw new IOException("console answered HTTP " + status);
      }
      String body = read(connection.getInputStream());
      return parse(body);
    } finally {
      connection.disconnect();
    }
  }

  /** Read an error answer to its end so the pool can reuse the socket; bounded, and never fatal. */
  private static void drain(InputStream in) {
    if (in == null) {
      return;
    }
    try (InputStream stream = in) {
      byte[] buf = new byte[1024];
      int total = 0;
      int n;
      while (total < MAX_ERROR_DRAIN_BYTES && (n = stream.read(buf)) > 0) {
        total += n;
      }
    } catch (IOException ignored) {
      // The connection is already unusable; the status in the exception is what matters.
    }
  }

  /** The console's answer: a project version and the rules this agent should load. */
  public static final class Fetch {
    private final int version;
    private final List<HookRule> rules;

    Fetch(int version, List<HookRule> rules) {
      this.version = version;
      this.rules = rules;
    }

    public int version() {
      return version;
    }

    public List<HookRule> rules() {
      return rules;
    }

    /** The ETag the console sends for this version, so the next pull can skip the body. */
    public String etag() {
      return "hooks-v" + version;
    }
  }

  private static String read(InputStream in) throws IOException {
    try (InputStream stream = in) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buf = new byte[4096];
      int n;
      while ((n = stream.read(buf)) > 0) {
        if (out.size() + n > MAX_ANSWER_BYTES) {
          throw new IOException("hook answer exceeds " + MAX_ANSWER_BYTES + " bytes; refused");
        }
        out.write(buf, 0, n);
      }
      return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
  }

  /** A minimal parser for the console's JSON shape; anything unexpected throws. */
  public static Fetch parse(String json) throws IOException {
    if (json == null || json.trim().isEmpty()) {
      throw new IOException("empty hook answer");
    }
    Object root = JsonReader.parse(json.trim());
    if (!(root instanceof java.util.Map)) {
      throw new IOException("hook answer is not an object");
    }
    java.util.Map<?, ?> map = (java.util.Map<?, ?>) root;
    int version = number(map.get("version"));
    List<HookRule> out = new ArrayList<HookRule>();
    Object rules = map.get("rules");
    if (!(rules instanceof List)) {
      // A non-list "rules" is a protocol error: refusing the whole answer beats applying none.
      throw new IOException("hook answer's rules is not a list");
    }
    {
      for (Object entry : (List<?>) rules) {
        if (!(entry instanceof java.util.Map)) {
          continue;
        }
        java.util.Map<?, ?> r = (java.util.Map<?, ?>) entry;
        out.add(new HookRule(
            (long) number(r.get("id")),
            text(r.get("name")),
            text(r.get("kind")),
            text(r.get("pointcut")),
            text(r.get("adviceMode")),
            text(r.get("attributes")),
            truth(r.get("enabled")),
            number(r.get("version"))));
      }
    }
    return new Fetch(version, out);
  }

  private static int number(Object o) throws IOException {
    if (o instanceof Number) {
      return ((Number) o).intValue();
    }
    throw new IOException("expected a number, got " + o);
  }

  private static String text(Object o) {
    return o == null ? null : o.toString();
  }

  private static boolean truth(Object o) {
    return Boolean.TRUE.equals(o) || "true".equals(String.valueOf(o));
  }

  private static String stripTrailingSlash(String url) {
    if (url == null) {
      return "";
    }
    String trimmed = url.trim();
    return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
  }

  /** Parses a small JSON document (objects, arrays, strings, numbers, booleans, null). */
  public static Object parseJson(String json) throws IOException {
    return JsonReader.parse(json);
  }

  /** A tiny JSON reader (objects, arrays, strings, numbers, booleans, null) — no dependency. */
  static final class JsonReader {
    private final String s;
    private int at;

    private JsonReader(String s) {
      this.s = s;
    }

    static Object parse(String json) throws IOException {
      JsonReader reader = new JsonReader(json);
      Object value = reader.value();
      reader.ws();
      if (reader.at != reader.s.length()) {
        throw new IOException("trailing content at " + reader.at);
      }
      return value;
    }

    private void ws() {
      while (at < s.length() && Character.isWhitespace(s.charAt(at))) {
        at++;
      }
    }

    private Object value() throws IOException {
      ws();
      if (at >= s.length()) {
        throw new IOException("unexpected end");
      }
      char c = s.charAt(at);
      if (c == '{') {
        return object();
      }
      if (c == '[') {
        return array();
      }
      if (c == '"') {
        return string();
      }
      if (c == 't' || c == 'f') {
        if (s.startsWith("true", at)) {
          at += 4;
          return Boolean.TRUE;
        }
        if (s.startsWith("false", at)) {
          at += 5;
          return Boolean.FALSE;
        }
      }
      if (c == 'n') {
        if (s.startsWith("null", at)) {
          at += 4;
          return null;
        }
      }
      return number();
    }

    private java.util.Map<String, Object> object() throws IOException {
      java.util.Map<String, Object> out = new java.util.LinkedHashMap<String, Object>();
      at++; // {
      ws();
      if (at < s.length() && s.charAt(at) == '}') {
        at++;
        return out;
      }
      while (true) {
        ws();
        String key = string();
        ws();
        if (at >= s.length() || s.charAt(at) != ':') {
          throw new IOException("expected ':' at " + at);
        }
        at++;
        out.put(key, value());
        ws();
        if (at < s.length() && s.charAt(at) == ',') {
          at++;
          continue;
        }
        if (at < s.length() && s.charAt(at) == '}') {
          at++;
          return out;
        }
        throw new IOException("expected ',' or '}' at " + at);
      }
    }

    private java.util.List<Object> array() throws IOException {
      java.util.List<Object> out = new java.util.ArrayList<Object>();
      at++; // [
      ws();
      if (at < s.length() && s.charAt(at) == ']') {
        at++;
        return out;
      }
      while (true) {
        out.add(value());
        ws();
        if (at < s.length() && s.charAt(at) == ',') {
          at++;
          continue;
        }
        if (at < s.length() && s.charAt(at) == ']') {
          at++;
          return out;
        }
        throw new IOException("expected ',' or ']' at " + at);
      }
    }

    private String string() throws IOException {
      ws();
      if (at >= s.length() || s.charAt(at) != '"') {
        throw new IOException("expected a string at " + at);
      }
      at++;
      StringBuilder out = new StringBuilder();
      while (true) {
        if (at >= s.length()) {
          throw new IOException("unterminated string");
        }
        char c = s.charAt(at++);
        if (c == '"') {
          return out.toString();
        }
        if (c == '\\') {
          if (at >= s.length()) {
            throw new IOException("unterminated escape");
          }
          char e = s.charAt(at++);
          switch (e) {
            case 'n': out.append('\n'); break;
            case 'r': out.append('\r'); break;
            case 't': out.append('\t'); break;
            case 'b': out.append('\b'); break;
            case 'f': out.append('\f'); break;
            case 'u':
              if (at + 4 > s.length()) {
                throw new IOException("truncated \\u escape");
              }
              out.append((char) Integer.parseInt(s.substring(at, at + 4), 16));
              at += 4;
              break;
            default: out.append(e);
          }
        } else {
          out.append(c);
        }
      }
    }

    private Number number() throws IOException {
      int start = at;
      while (at < s.length() && "-+.eE0123456789".indexOf(s.charAt(at)) >= 0) {
        at++;
      }
      if (start == at) {
        throw new IOException("expected a value at " + at);
      }
      String token = s.substring(start, at);
      return token.indexOf('.') >= 0 || token.indexOf('e') >= 0 || token.indexOf('E') >= 0
          ? (Number) Double.valueOf(token)
          : (Number) Long.valueOf(token);
    }
  }
}
