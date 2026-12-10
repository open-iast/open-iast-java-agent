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

  /**
   * A tag and the object that carried it when it was stamped. A sanitiser returns a new value, so
   * the encoding it proves belongs to that value; when the value is later rebuilt (a substring, a
   * concatenation) the tag must follow the data, or a perfectly encoded output is reported as an
   * XSS again.
   */
  static final class TagMark {
    final TaintTag tag;
    final Object carrier;

    TagMark(TaintTag tag, Object carrier) {
      this.tag = tag;
      this.carrier = carrier;
    }
  }

  private static final ThreadLocal<IdentityHashMap<Object, LinkedHashSet<TagMark>>> STORE =
      new ThreadLocal<IdentityHashMap<Object, LinkedHashSet<TagMark>>>();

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
    IdentityHashMap<Object, LinkedHashSet<TagMark>> map = store();
    LinkedHashSet<TagMark> set = map.get(value);
    if (set == null) {
      set = new LinkedHashSet<TagMark>();
      map.put(value, set);
    }
    for (TaintTag tag : tags) {
      if (tag == null) {
        continue;
      }
      boolean seen = false;
      for (TagMark mark : set) {
        if (mark.tag == tag) {
          seen = true;
          break;
        }
      }
      if (!seen) {
        set.add(new TagMark(tag, value));
      }
    }
  }

  /**
   * The tags on {@code value}, never null (empty when untagged).
   *
   * <p>The value's own stamps are the answer. A value that carries no stamp of its own but lies
   * inside a stamped value's text (the application sliced or concatenated an encoded string)
   * inherits the stamp — but only when the encoded carrier's whole text occurs in the value, which
   * is what proves the encoded representation was not dismantled: a URL-encoded or URL-decoded
   * copy no longer contains the encoded text verbatim, so it is not exempt.
   */
  static Set<TaintTag> tagsOf(Object value) {
    if (value == null) {
      return Collections.emptySet();
    }
    rollIfNewRequest();
    IdentityHashMap<Object, LinkedHashSet<TagMark>> map = STORE.get();
    if (map == null) {
      return Collections.emptySet();
    }
    LinkedHashSet<TagMark> own = map.get(value);
    LinkedHashSet<TaintTag> tags = new LinkedHashSet<TaintTag>();
    if (own != null) {
      for (TagMark mark : own) {
        tags.add(mark.tag);
      }
    }
    if (!(value instanceof CharSequence)) {
      return tags.isEmpty() ? Collections.<TaintTag>emptySet() : Collections.unmodifiableSet(tags);
    }
    String text = value.toString();
    for (Map.Entry<Object, LinkedHashSet<TagMark>> entry : map.entrySet()) {
      Object carrier = entry.getKey();
      if (carrier == value || !(carrier instanceof CharSequence)) {
        continue;
      }
      String encoded = carrier.toString();
      if (encoded.isEmpty() || !text.contains(encoded)) {
        continue;
      }
      // Only a carrier that belongs to this request's data flow can lend its encoding once more:
      // the store may still hold a previous request's marks on a pooled thread, and an encoded
      // "abc" from another request must not exempt this request's "abc".
      if (!com.github.cc11001100.weavergirl.api.taint.Taint.isTainted(carrier)) {
        continue;
      }
      for (TagMark mark : entry.getValue()) {
        tags.add(mark.tag);
      }
    }
    return tags.isEmpty() ? Collections.<TaintTag>emptySet() : Collections.unmodifiableSet(tags);
  }

  /** Remove every tag from {@code value}. */
  static void clear(Object value) {
    if (value == null) {
      return;
    }
    IdentityHashMap<Object, LinkedHashSet<TagMark>> map = STORE.get();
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
    IdentityHashMap<Object, LinkedHashSet<TagMark>> map = STORE.get();
    if (map == null) {
      return Collections.emptyMap();
    }
    Map<Object, List<TaintTag>> out = new java.util.LinkedHashMap<Object, List<TaintTag>>();
    for (Map.Entry<Object, LinkedHashSet<TagMark>> e : map.entrySet()) {
      List<TaintTag> tags = new ArrayList<TaintTag>();
      for (TagMark mark : e.getValue()) {
        tags.add(mark.tag);
      }
      out.put(e.getKey(), tags);
    }
    return out;
  }

  private static IdentityHashMap<Object, LinkedHashSet<TagMark>> store() {
    IdentityHashMap<Object, LinkedHashSet<TagMark>> map = STORE.get();
    if (map == null) {
      map = new IdentityHashMap<Object, LinkedHashSet<TagMark>>();
      STORE.set(map);
    }
    return map;
  }
}
