package com.github.java.sec.openiast.idor;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Tracks tainted object ids <em>by value</em>, not only by object identity.
 *
 * <p>The base's taint lives on object identity: {@code Taint.tag(str, "http.parameter:id")} marks
 * that exact String, and {@code Taint.sources(otherInt)} is empty. But a real app rarely passes the
 * request String straight to the DAO — it parses it ({@code Integer.parseInt(id)}), trims it,
 * wraps it, converts it to a UUID. The value is still attacker data; the object is new. An
 * identity-only model misses every such flow, which is exactly the bench's {@code /order-parsed}
 * gap.
 *
 * <p>This tracker records the <em>string form</em> of an id that carried request taint, so the
 * object-access hook can ask "is this id's value one a request tainted earlier?" even when the
 * object is a fresh Integer. It is per-request (a request's parsed ids must not leak to the next
 * request on a pooled worker), bounded, and cleared at the request entry.
 *
 * <p>Precision trade-off: two different ids with the same string are the same value; an id
 * string that coincidentally equals a request id would be a false positive. In practice an object
 * id the DAO fetches by is exactly the value the request supplied, so this is the right granularity
 * for IDOR — and it closes the parse/convert gap that identity tracking cannot.
 */
final class IdorValueTracker {

  private static final ThreadLocal<Map<String, String>> VALUES = new ThreadLocal<Map<String, String>>();

  /** Cap so a large request does not grow this without bound. */
  private static final int MAX = 4096;

  private IdorValueTracker() {}

  /**
   * Remember that the string form of {@code id} carried {@code source} taint. Called at an id
   * source, and at the object-access hook for the id it is about to send to the DAO (so a value
   * seen as a String is matched when the same value arrives as an Integer).
   */
  static void remember(Object id, String source) {
    if (id == null || source == null) {
      return;
    }
    String key = stringForm(id);
    if (key == null) {
      return;
    }
    Map<String, String> map = VALUES.get();
    if (map == null) {
      map = new LinkedHashMap<String, String>();
      VALUES.set(map);
    }
    if (map.size() >= MAX && !map.containsKey(key)) {
      // Bounded: drop the oldest entry (LinkedHashMap insertion order).
      java.util.Iterator<String> it = map.keySet().iterator();
      if (it.hasNext()) {
        it.next();
        it.remove();
      }
    }
    map.put(key, source);
  }

  /** The source this id's value was tainted with, or null. */
  static String sourceOf(Object id) {
    if (id == null) {
      return null;
    }
    Map<String, String> map = VALUES.get();
    return map == null ? null : map.get(stringForm(id));
  }

  /** Forget an id's value after a sanitiser proved it safe. */
  static void clearValue(Object id) {
    if (id == null) {
      return;
    }
    Map<String, String> map = VALUES.get();
    if (map != null) {
      map.remove(stringForm(id));
    }
  }

  /** Clear this thread's tracker at the end of a request. */
  static void clear() {
    VALUES.remove();
  }

  /**
   * The canonical string form: a String as-is, a Number/UUID/Boolean via toString. Objects without
   * a scalar form (a Date, a bean) are not ids and return null.
   */
  private static String stringForm(Object id) {
    if (id instanceof CharSequence) {
      return id.toString();
    }
    if (id instanceof Number || id instanceof java.util.UUID || id instanceof Character
        || id instanceof Boolean) {
      return id.toString();
    }
    return null;
  }
}
