package com.github.java.sec.openiast.store;

import java.util.HashMap;
import java.util.Map;

/** Interns tag names to small non-negative ints within one request scope. */
public final class TagTable {

  private final Map<String, Integer> byName = new HashMap<String, Integer>();
  private int next;

  public int intern(String name) {
    if (name == null) {
      return -1;
    }
    Integer id = byName.get(name);
    if (id != null) {
      return id.intValue();
    }
    int assigned = next++;
    byName.put(name, Integer.valueOf(assigned));
    return assigned;
  }

  /** The id for {@code name} if interned, else null. */
  public Integer entry(String name) {
    return byName.get(name);
  }

  public String name(int id) {
    for (Map.Entry<String, Integer> e : byName.entrySet()) {
      if (e.getValue().intValue() == id) {
        return e.getKey();
      }
    }
    return null;
  }

  public int size() {
    return next;
  }

  public java.util.Set<Map.Entry<String, Integer>> entries() {
    return byName.entrySet();
  }
}
