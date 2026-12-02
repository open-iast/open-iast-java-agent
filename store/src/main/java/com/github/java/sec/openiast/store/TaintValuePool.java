package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Interns {@link TaintValue}s per request scope: equal source+tag sets (and the same name) share
 * one row, so N JVM objects carrying the same logical datum carry one source/tag set, not N.
 */
final class TaintValuePool {

  private final Map<String, TaintValue> pool = new HashMap<String, TaintValue>();
  private int nextId;

  TaintValue intern(String name, SourceSet sources, TagSet tags) {
    String key = (name == null ? "" : name) + '|' + sources + '|' + tags;
    TaintValue v = pool.get(key);
    if (v == null) {
      v = new TaintValue(nextId++, name, sources, tags);
      pool.put(key, v);
    }
    return v;
  }

  public int size() {
    return pool.size();
  }

  public List<TaintValue> list() {
    return new ArrayList<TaintValue>(pool.values());
  }

  public void clear() {
    pool.clear();
    nextId = 0;
  }
}
