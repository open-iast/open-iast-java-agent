package com.github.java.sec.openiast.common;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** An immutable catalogue of {@link SourceEntry}s keyed by id. */
public final class SourceCatalog {

  private final Map<String, SourceEntry> entries;

  private SourceCatalog(Map<String, SourceEntry> entries) {
    this.entries = Collections.unmodifiableMap(entries);
  }

  public static SourceCatalog of(Collection<SourceEntry> entries) {
    Map<String, SourceEntry> map = new LinkedHashMap<String, SourceEntry>();
    for (SourceEntry entry : entries) {
      map.put(entry.getId(), entry);
    }
    return new SourceCatalog(map);
  }

  public SourceEntry get(String id) {
    return entries.get(id);
  }

  public Map<String, SourceEntry> all() {
    return entries;
  }

  /** Sources whose matcher names a class: what the plugin registers as method interceptors. */
  public Collection<SourceEntry> withClassMatcher() {
    java.util.List<SourceEntry> matching = new java.util.ArrayList<SourceEntry>();
    for (SourceEntry entry : entries.values()) {
      if (entry.getMatcher().hasClass()) {
        matching.add(entry);
      }
    }
    return matching;
  }

  public SourceCatalog merge(SourceCatalog overrides) {
    Map<String, SourceEntry> map = new LinkedHashMap<String, SourceEntry>(entries);
    map.putAll(overrides.entries);
    return new SourceCatalog(map);
  }
}
