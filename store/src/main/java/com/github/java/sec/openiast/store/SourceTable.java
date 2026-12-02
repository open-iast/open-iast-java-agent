package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Interns source labels to small non-negative ints within one request scope. */
public final class SourceTable {

  private final Map<String, Integer> byLabel = new HashMap<String, Integer>();
  private final List<String> byId = new ArrayList<String>();
  private final List<SourceRef> refs = new ArrayList<SourceRef>();

  /** The id of {@code label}, creating a new one on first sight. */
  public int intern(String label) {
    return internLabel(label);
  }

  /** The root source ref for {@code label}. */
  public SourceRef ref(String label) {
    int id = internLabel(label);
    return ref(id);
  }

  /** A derived source ref: the same label, but recorded as coming from {@code parent} via {@code via}. */
  public SourceRef derive(String label, SourceRef parent, String via) {
    int id = internLabel(label);
    return new SourceRef(id, label, parent, via);
  }

  private int internLabel(String label) {
    if (label == null) {
      return -1;
    }
    Integer id = byLabel.get(label);
    if (id != null) {
      return id.intValue();
    }
    int next = byId.size();
    byLabel.put(label, Integer.valueOf(next));
    byId.add(label);
    refs.add(new SourceRef(next, label, null, ""));
    return next;
  }

  /** The stored ref for an id (a root, with no derivation). */
  public SourceRef ref(int id) {
    if (id < 0 || id >= refs.size()) {
      return null;
    }
    return refs.get(id);
  }

  /** The original id-based intern (kept for compatibility). */
  private int internLegacy(String label) {
    if (label == null) {
      return -1;
    }
    Integer id = byLabel.get(label);
    if (id != null) {
      return id.intValue();
    }
    int next = byId.size();
    byLabel.put(label, Integer.valueOf(next));
    byId.add(label);
    return next;
  }

  /** A new id for a label declared directly (used when a rule names its source). */
  public SourceSet set(String label) {
    return SourceSet.of(intern(label));
  }

  /** The label for {@code id}, or null when unknown. */
  public String label(int id) {
    if (id < 0 || id >= byId.size()) {
      return null;
    }
    return byId.get(id);
  }

  public int size() {
    return byId.size();
  }

  /** Every (label, id) pair, in intern order. */
  public java.util.Set<java.util.Map.Entry<String, Integer>> entries() {
    return byLabel.entrySet();
  }
}
