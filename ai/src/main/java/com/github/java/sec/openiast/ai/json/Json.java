package com.github.java.sec.openiast.ai.json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small, dependency-free JSON reader for model replies. Every AI feature eventually has to pull
 * fields out of a JSON object the model returned; keeping one tolerant reader in the AI module
 * means a feature only writes its prompt and its field mapping.
 *
 * <p>It parses the standard JSON value set — object, array, string, number, boolean, null — into
 * {@code Map<String,Object>}, {@code List<Object>}, {@code String}, {@code Number}, {@code Boolean}
 * and {@code null}. Accessors compare keys case-insensitively because models vary on casing. Java 8,
 * no external library, matching the rest of this module.
 */
public final class Json {

  private final String text;
  private int pos;

  private Json(String text) {
    this.text = text;
  }

  /** Parse a JSON document. The whole input must be one value plus whitespace. */
  public static Object parse(String json) throws JsonException {
    if (json == null) {
      throw new JsonException("null JSON");
    }
    Json p = new Json(json);
    p.skipWhitespace();
    Object value = p.readValue();
    p.skipWhitespace();
    if (p.pos < p.text.length()) {
      throw new JsonException("trailing content at " + p.pos);
    }
    return value;
  }

  /** Parse and require a JSON object (the common case for a model's structured reply). */
  public static Map<String, Object> parseObject(String json) throws JsonException {
    return asObject(parse(json));
  }

  /**
   * Parse the first JSON object found in free text. Models wrap JSON in markdown fences or add a
   * sentence around it; a feature asking for JSON should still get its fields.
   */
  public static Map<String, Object> parseObjectLoose(String text) throws JsonException {
    if (text == null) {
      throw new JsonException("null JSON");
    }
    int start = text.indexOf('{');
    int end = text.lastIndexOf('}');
    if (start < 0 || end <= start) {
      throw new JsonException("no JSON object in the reply");
    }
    return parseObject(text.substring(start, end + 1));
  }

  /** The value at {@code key} (case-insensitive), or null. */
  public static Object get(Map<String, Object> object, String key) {
    if (object == null || key == null) {
      return null;
    }
    for (Map.Entry<String, Object> e : object.entrySet()) {
      if (e.getKey() != null && e.getKey().equalsIgnoreCase(key)) {
        return e.getValue();
      }
    }
    return null;
  }

  /** A string field, or null. A non-string value is rendered with {@code String.valueOf}. */
  public static String string(Map<String, Object> object, String key) {
    Object v = get(object, key);
    return v == null ? null : String.valueOf(v);
  }

  /** A numeric field, or {@code fallback} when absent or not a number. */
  public static double number(Map<String, Object> object, String key, double fallback) {
    Object v = get(object, key);
    if (v instanceof Number) {
      return ((Number) v).doubleValue();
    }
    if (v instanceof String) {
      try {
        return Double.parseDouble(((String) v).trim());
      } catch (NumberFormatException ignored) {
        return fallback;
      }
    }
    return fallback;
  }

  /** A boolean field, or {@code fallback} when absent or not a boolean. */
  public static boolean bool(Map<String, Object> object, String key, boolean fallback) {
    Object v = get(object, key);
    if (v instanceof Boolean) {
      return (Boolean) v;
    }
    if (v instanceof String) {
      String s = ((String) v).trim();
      if ("true".equalsIgnoreCase(s)) return true;
      if ("false".equalsIgnoreCase(s)) return false;
    }
    return fallback;
  }

  @SuppressWarnings("unchecked")
  public static Map<String, Object> asObject(Object value) throws JsonException {
    if (!(value instanceof Map)) {
      throw new JsonException("expected a JSON object, got "
          + (value == null ? "null" : value.getClass().getSimpleName()));
    }
    return (Map<String, Object>) value;
  }

  @SuppressWarnings("unchecked")
  public static List<Object> asArray(Object value) throws JsonException {
    if (!(value instanceof List)) {
      throw new JsonException("expected a JSON array, got "
          + (value == null ? "null" : value.getClass().getSimpleName()));
    }
    return (List<Object>) value;
  }

  // ---- parser ----

  private Object readValue() throws JsonException {
    if (pos >= text.length()) {
      throw new JsonException("unexpected end of JSON");
    }
    char c = text.charAt(pos);
    switch (c) {
      case '{':
        return readObject();
      case '[':
        return readArray();
      case '"':
        return readString();
      case 't':
        expect("true");
        return Boolean.TRUE;
      case 'f':
        expect("false");
        return Boolean.FALSE;
      case 'n':
        expect("null");
        return null;
      default:
        return readNumber();
    }
  }

  private Map<String, Object> readObject() throws JsonException {
    Map<String, Object> out = new LinkedHashMap<String, Object>();
    pos++; // {
    skipWhitespace();
    if (peek() == '}') {
      pos++;
      return out;
    }
    while (true) {
      skipWhitespace();
      if (peek() != '"') {
        throw new JsonException("expected a key string at " + pos);
      }
      String key = readString();
      skipWhitespace();
      if (peek() != ':') {
        throw new JsonException("expected ':' at " + pos);
      }
      pos++;
      skipWhitespace();
      out.put(key, readValue());
      skipWhitespace();
      char c = peek();
      if (c == ',') {
        pos++;
        continue;
      }
      if (c == '}') {
        pos++;
        return out;
      }
      throw new JsonException("expected ',' or '}' at " + pos);
    }
  }

  private List<Object> readArray() throws JsonException {
    List<Object> out = new ArrayList<Object>();
    pos++; // [
    skipWhitespace();
    if (peek() == ']') {
      pos++;
      return out;
    }
    while (true) {
      skipWhitespace();
      out.add(readValue());
      skipWhitespace();
      char c = peek();
      if (c == ',') {
        pos++;
        continue;
      }
      if (c == ']') {
        pos++;
        return out;
      }
      throw new JsonException("expected ',' or ']' at " + pos);
    }
  }

  private String readString() throws JsonException {
    pos++; // opening quote
    StringBuilder out = new StringBuilder();
    while (pos < text.length()) {
      char c = text.charAt(pos++);
      if (c == '"') {
        return out.toString();
      }
      if (c != '\\') {
        out.append(c);
        continue;
      }
      if (pos >= text.length()) {
        throw new JsonException("unterminated escape");
      }
      char e = text.charAt(pos++);
      switch (e) {
        case '"': out.append('"'); break;
        case '\\': out.append('\\'); break;
        case '/': out.append('/'); break;
        case 'b': out.append('\b'); break;
        case 'f': out.append('\f'); break;
        case 'n': out.append('\n'); break;
        case 'r': out.append('\r'); break;
        case 't': out.append('\t'); break;
        case 'u':
          if (pos + 4 > text.length()) {
            throw new JsonException("bad \\u escape");
          }
          String hex = text.substring(pos, pos + 4);
          pos += 4;
          try {
            out.append((char) Integer.parseInt(hex, 16));
          } catch (NumberFormatException ex) {
            throw new JsonException("bad \\u escape: " + hex);
          }
          break;
        default:
          throw new JsonException("unknown escape \\" + e);
      }
    }
    throw new JsonException("unterminated string");
  }

  private Number readNumber() throws JsonException {
    int start = pos;
    if (peek() == '-') {
      pos++;
    }
    while (pos < text.length()) {
      char c = text.charAt(pos);
      if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
        pos++;
      } else {
        break;
      }
    }
    String token = text.substring(start, pos);
    if (token.isEmpty()) {
      throw new JsonException("unexpected character at " + start);
    }
    try {
      if (token.indexOf('.') < 0 && token.indexOf('e') < 0 && token.indexOf('E') < 0) {
        long l = Long.parseLong(token);
        if (l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE) {
          return (int) l;
        }
        return l;
      }
      return Double.parseDouble(token);
    } catch (NumberFormatException e) {
      throw new JsonException("bad number: " + token);
    }
  }

  private void expect(String literal) throws JsonException {
    if (!text.startsWith(literal, pos)) {
      throw new JsonException("expected " + literal + " at " + pos);
    }
    pos += literal.length();
  }

  private char peek() throws JsonException {
    if (pos >= text.length()) {
      throw new JsonException("unexpected end of JSON");
    }
    return text.charAt(pos);
  }

  private void skipWhitespace() {
    while (pos < text.length()) {
      char c = text.charAt(pos);
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        pos++;
      } else {
        break;
      }
    }
  }
}
