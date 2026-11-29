package com.github.java.sec.openiast.core;

import com.github.java.sec.openiast.common.TaintTag;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What tags a value carries, per thread. A tag says what a value is or has been through (HTML
 * encoded, numeric-limited, validated), separate from the base's taint source (where the data came
 * from).
 *
 * <p>It is per-thread because a request's values are tagged while it is handled and must not leak
 * to another request on a pooled thread. The store is cleaned when the taint scope closes, via
 * {@link #clearThread()}, which the product calls from a scope listener.
 *
 * <p>Identity, not equals: the base's taint is identity-based too, and two equal strings from two
 * parameters must be told apart by their encodings. The store is in {@code core}, which the
 * sanitiser interceptor and the sink interceptor both live in — one class loader, so no split.
 */
final class TaintTagStore {

  private static final ThreadLocal<IdentityHashMap<Object, LinkedHashSet<TaintTag>>> STORE =
      new ThreadLocal<IdentityHashMap<Object, LinkedHashSet<TaintTag>>>();

  /** Whether this thread had a taint scope open the last time the store was touched. */
  private static final ThreadLocal<Boolean> IN_SCOPE = new ThreadLocal<Boolean>();

  private TaintTagStore() {}

  /**
   * Detect a new request on a pooled thread: the taint scope went from closed to open since the
   * last touch, so the previous request's marks must be dropped before this one adds its own. This
   * is what keeps a tag from leaking across two requests that share a worker thread.
   */
  private static void rollIfNewRequest() {
    boolean nowInScope = com.github.cc11001100.weavergirl.api.taint.Taint.hasScope();
    Boolean was = IN_SCOPE.get();
    if (nowInScope && (was == null || !was)) {
      STORE.remove(); // a fresh request begins
      IN_SCOPE.set(Boolean.TRUE);
    } else if (!nowInScope && was != null && was) {
      IN_SCOPE.set(Boolean.FALSE);
    }
  }

  /** Add tags to {@code value}. Nulls are ignored. */
  static void stamp(Object value, TaintTag... tags) {
    if (value == null || tags == null) {
      return;
    }
    rollIfNewRequest();
    IdentityHashMap<Object, LinkedHashSet<TaintTag>> map = store();
    LinkedHashSet<TaintTag> set = map.get(value);
    if (set == null) {
      set = new LinkedHashSet<TaintTag>();
      map.put(value, set);
    }
    for (TaintTag tag : tags) {
      if (tag != null) {
        set.add(tag);
      }
    }
  }

  /** The tags on {@code value}, never null (empty when untagged). */
  static Set<TaintTag> tagsOf(Object value) {
    if (value == null) {
      return Collections.emptySet();
    }
    rollIfNewRequest();
    IdentityHashMap<Object, LinkedHashSet<TaintTag>> map = STORE.get();
    if (map == null) {
      return Collections.emptySet();
    }
    LinkedHashSet<TaintTag> set = map.get(value);
    return set == null ? Collections.<TaintTag>emptySet() : Collections.unmodifiableSet(set);
  }

  /** Remove every tag from {@code value}. */
  static void clear(Object value) {
    if (value == null) {
      return;
    }
    IdentityHashMap<Object, LinkedHashSet<TaintTag>> map = STORE.get();
    if (map != null) {
      map.remove(value);
    }
  }

  /** Drop this thread's whole store, at the end of a request. */
  static void clearThread() {
    STORE.remove();
  }

  /** Every tagged value on this thread and its tags, for a debug endpoint. */
  static Map<Object, List<TaintTag>> snapshot() {
    IdentityHashMap<Object, LinkedHashSet<TaintTag>> map = STORE.get();
    if (map == null) {
      return Collections.emptyMap();
    }
    Map<Object, List<TaintTag>> out = new java.util.LinkedHashMap<Object, List<TaintTag>>();
    for (Map.Entry<Object, LinkedHashSet<TaintTag>> e : map.entrySet()) {
      out.put(e.getKey(), new ArrayList<TaintTag>(e.getValue()));
    }
    return out;
  }

  private static IdentityHashMap<Object, LinkedHashSet<TaintTag>> store() {
    IdentityHashMap<Object, LinkedHashSet<TaintTag>> map = STORE.get();
    if (map == null) {
      map = new IdentityHashMap<Object, LinkedHashSet<TaintTag>>();
      STORE.set(map);
    }
    return map;
  }
}
