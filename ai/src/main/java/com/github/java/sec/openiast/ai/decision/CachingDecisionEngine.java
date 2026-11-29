package com.github.java.sec.openiast.ai.decision;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A decorator that remembers decisions per subject fingerprint. AI judgement — especially an LLM
 * call — is the expensive part of an AI feature; the same subject (same finding, same value, same
 * call site) is usually judged the same way, and a scanner sees it again on every request. This
 * keeps a bounded, time-limited cache in front of any {@link DecisionEngine} so repeated subjects
 * cost nothing after the first judgement.
 *
 * <p>It is deliberately generic: it knows a subject's fingerprint, not what the subject means. Any
 * feature built on the AI module gets the same reuse by wrapping its engine.
 *
 * <p>Entries expire after {@code ttlMs}; the oldest are evicted when {@code maxEntries} is reached.
 * Not caching failures: a throwing delegate propagates and nothing is stored, so a transient LLM
 * outage does not pin a bad answer.
 */
public final class CachingDecisionEngine implements DecisionEngine {

  private final DecisionEngine delegate;
  private final int maxEntries;
  private final long ttlMs;
  private final Map<String, Cached> cache;

  public CachingDecisionEngine(DecisionEngine delegate, int maxEntries, long ttlMs) {
    if (delegate == null) {
      throw new IllegalArgumentException("delegate");
    }
    this.delegate = delegate;
    this.maxEntries = maxEntries > 0 ? maxEntries : 1024;
    this.ttlMs = ttlMs > 0 ? ttlMs : 600_000L;
    // Access-order LRU; guarded by `this` (judgement is not a hot path compared with the call it
    // avoids).
    this.cache =
        new LinkedHashMap<String, Cached>(16, 0.75f, true) {
          @Override
          protected boolean removeEldestEntry(Map.Entry<String, Cached> eldest) {
            return size() > CachingDecisionEngine.this.maxEntries;
          }
        };
  }

  @Override
  public String name() {
    return delegate.name();
  }

  @Override
  public boolean available() {
    return delegate.available();
  }

  @Override
  public Decision evaluate(Subject subject) throws DecisionException {
    String key = fingerprint(subject);
    long now = System.currentTimeMillis();
    synchronized (this) {
      Cached hit = cache.get(key);
      if (hit != null) {
        if (hit.expiresAt > now) {
          return hit.decision;
        }
        cache.remove(key);
      }
    }
    Decision decision = delegate.evaluate(subject);
    if (decision != null) {
      synchronized (this) {
        cache.put(key, new Cached(decision, now + ttlMs));
      }
    }
    return decision;
  }

  /**
   * A stable key for a subject. It lists every field a rule may score on, so two subjects only
   * collide when they would be judged identically. Signals are included in insertion order because
   * their order is part of the feature's intent (a caller that reorders them expects a new key).
   */
  static String fingerprint(Subject s) {
    StringBuilder b = new StringBuilder(64);
    b.append(s.getId()).append('\u0001')
        .append(s.getCategory()).append('\u0001')
        .append(s.getDescription()).append('\u0001')
        .append(s.getPayload()).append('\u0001');
    for (Map.Entry<String, Object> e : s.getSignals().entrySet()) {
      b.append(e.getKey()).append('=').append(e.getValue()).append('\u0002');
    }
    return b.toString();
  }

  private static final class Cached {
    final Decision decision;
    final long expiresAt;

    Cached(Decision decision, long expiresAt) {
      this.decision = decision;
      this.expiresAt = expiresAt;
    }
  }
}
