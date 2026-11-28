package com.github.java.sec.openiast.common;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * An immutable, ordered set of {@link Rule}s keyed by id. Rules for the same class are what the
 * plugin turns into interceptor definitions; the registry is read-only after construction so a
 * rule pack is safe to share between the plugin and any tooling that inspects it.
 */
public final class RuleSet {

  private final Map<String, Rule> byId;

  private RuleSet(Map<String, Rule> byId) {
    this.byId = byId;
  }

  public static RuleSet empty() {
    return new RuleSet(Collections.<String, Rule>emptyMap());
  }

  public static RuleSet of(Collection<Rule> rules) {
    Map<String, Rule> map = new LinkedHashMap<String, Rule>();
    for (Rule rule : rules) {
      map.put(rule.getId(), rule);
    }
    return new RuleSet(Collections.unmodifiableMap(map));
  }

  /** Merge two rule sets. An id present in both is replaced by the one in {@code overrides}. */
  public RuleSet merge(RuleSet overrides) {
    Map<String, Rule> map = new LinkedHashMap<String, Rule>(byId);
    for (Rule rule : overrides.byId.values()) {
      map.put(rule.getId(), rule);
    }
    return new RuleSet(Collections.unmodifiableMap(map));
  }

  /** Keep only rules that apply to the named class (plus classless rules). */
  public List<Rule> forClass(String className) {
    List<Rule> matching = new ArrayList<Rule>();
    for (Rule rule : byId.values()) {
      if (rule.getMatcher().matchesClass(className)) {
        matching.add(rule);
      }
    }
    return matching;
  }

  /** Only rules that declare a class: what the plugin registers as method interceptors. */
  public List<Rule> withClassMatcher() {
    List<Rule> matching = new ArrayList<Rule>();
    for (Rule rule : byId.values()) {
      if (rule.getMatcher().hasClass()) {
        matching.add(rule);
      }
    }
    return matching;
  }

  public List<Rule> all() {
    return new ArrayList<Rule>(byId.values());
  }

  public Rule get(String id) {
    return byId.get(id);
  }

  public int size() {
    return byId.size();
  }
}
