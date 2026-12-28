package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import java.util.ArrayList;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The store SPI: a plugin-installed backend is what every taint call goes through, and
 * uninstalling it restores the base's own store.
 */
class TaintStoreSpiTest {

  @AfterEach
  void restore() {
    TaintBridge.installStore(null);
  }

  /** A minimal backend that records calls and keeps its own per-thread map. */
  private static final class RecordingStore implements TaintBridge.TaintStore {
    final java.util.List<String> calls = new ArrayList<String>();
    final ThreadLocal<java.util.Map<Object, String>> marks =
        ThreadLocal.withInitial(java.util.HashMap::new);
    int open;
    int closed;

    @Override
    public void openScope() {
      calls.add("open");
      open++;
    }

    @Override
    public void closeScope() {
      calls.add("close");
      closed++;
    }

    @Override
    public boolean hasScope() {
      return open > closed;
    }

    @Override
    public long currentScopeId() {
      return open - closed;
    }

    @Override
    public void tag(Object value, String source) {
      calls.add("tag");
      if (value != null && source != null) {
        marks.get().put(value, source);
      }
    }

    @Override
    public boolean isTainted(Object value) {
      return marks.get().containsKey(value);
    }

    @Override
    public boolean hasAnyMark(Object value) {
      return marks.get().containsKey(value);
    }

    @Override
    public ArrayList<TaintBridge.Range> lookup(Object value) {
      String source = marks.get().get(value);
      if (source == null) {
        return null;
      }
      ArrayList<TaintBridge.Range> out = new ArrayList<TaintBridge.Range>();
      int len = value instanceof CharSequence ? ((CharSequence) value).length() : 0;
      // The SPI's slice type is package-private-constructed; a backend builds one through the
      // package's own factory (TaintBridge's lookup returns the same type).
      out.add(TaintBridge.range(0, len, source));
      return out;
    }

    @Override
    public boolean clear(Object value) {
      return marks.get().remove(value) != null;
    }

    @Override
    public Object capture() {
      return new java.util.HashMap<Object, String>(marks.get());
    }

    @Override
    public void restore(Object snapshot) {
      marks.get().clear();
      if (snapshot instanceof java.util.Map) {
        @SuppressWarnings("unchecked")
        java.util.Map<Object, String> copy = (java.util.Map<Object, String>) snapshot;
        marks.get().putAll(copy);
      }
    }

    @Override
    public void collectLabels(Set<String> into) {
      into.addAll(marks.get().values());
    }
  }

  @Test
  void everyTaintCallRoutesThroughTheInstalledStore() {
    RecordingStore store = new RecordingStore();
    TaintBridge.installStore(store);

    Taint.openScope();
    assertTrue(Taint.hasScope());
    assertTrue(store.calls.contains("open"));

    String q = "abc";
    Taint.tag(q, "http.parameter:q");
    assertTrue(store.calls.contains("tag"));
    assertTrue(Taint.isTainted(q));
    assertEquals(1, Taint.ranges(q).size());
    assertEquals("http.parameter:q", Taint.ranges(q).get(0).getSource());

    assertTrue(Taint.untaint(q));
    assertFalse(Taint.isTainted(q));

    Object snapshot = Taint.captureContext();
    Taint.restoreContext(snapshot);

    Taint.closeScope();
    assertTrue(store.calls.contains("close"));
    assertFalse(Taint.hasScope());
  }

  @Test
  void uninstallingRestoresTheBaseStore() {
    RecordingStore store = new RecordingStore();
    TaintBridge.installStore(store);
    Taint.openScope();
    String q = "abc";
    Taint.tag(q, "p");
    Taint.closeScope();

    TaintBridge.installStore(null);

    // The base's own store is back: its scope is independent of the recording backend's counters.
    Taint.openScope();
    String r = "xyz";
    Taint.tag(r, "http.parameter:r");
    assertTrue(Taint.isTainted(r));
    assertFalse(store.isTainted(r), "the recording backend is not consulted after uninstall");
    Taint.closeScope();
  }
}
