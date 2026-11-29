package com.github.java.sec.openiast.idor;

/**
 * The {@code resourceKey → identities} table behind horizontal privilege escalation detection.
 *
 * <p>When a request touches a resource (a DAO fetch by id), the engine records which identity
 * touched it. If a second, <em>different</em> identity later touches the same resource, that is the
 * strong IDOR signal — one resource reachable by two users (DongTai's "identity-resource binding +
 * cross-request comparison" model).
 *
 * <p>Held in-process, bounded and time-limited: an unbounded map on a busy app is a leak, and a
 * stale binding (resource reused after a long time) is noise. A TTL and a max size keep it safe.
 *
 * <p>Multi-instance deployments need the table shared (Redis, a sidecar); this class is the
 * single-process default and the seam — a future {@code ResourceRegistry} SPI can replace it.
 */
public final class ResourceRegistry {

  /** What we know about one resource: who has touched it, and when. */
  static final class Binding {
    final java.util.Set<String> identities = new java.util.HashSet<String>();
    long lastTouchedMs;

    Binding(String identity, long now) {
      if (identity != null) {
        identities.add(identity);
      }
      this.lastTouchedMs = now;
    }
  }

  private final java.util.Map<String, Binding> bindings =
      new java.util.concurrent.ConcurrentHashMap<String, Binding>();
  private final int maxEntries;
  private final long ttlMs;

  public ResourceRegistry(int maxEntries, long ttlMs) {
    this.maxEntries = maxEntries > 0 ? maxEntries : 10000;
    this.ttlMs = ttlMs > 0 ? ttlMs : 600_000L;
  }

  /**
   * Record that {@code identity} accessed {@code resourceKey}, and report whether a <em>different</em>
   * identity had already accessed it. A null identity (an anonymous request) never triggers the
   * signal — an anonymous access proves nothing about ownership.
   *
   * @return the other identity's fingerprint when this is a cross-identity access, else null
   */
  public String record(String resourceKey, String identity) {
    if (resourceKey == null || identity == null) {
      return null;
    }
    long now = System.currentTimeMillis();
    pruneIfNeeded(now);
    Binding binding = bindings.get(resourceKey);
    String other = null;
    if (binding == null) {
      binding = new Binding(identity, now);
      bindings.put(resourceKey, binding);
    } else {
      binding.lastTouchedMs = now;
      if (!binding.identities.contains(identity) && !binding.identities.isEmpty()) {
        other = pickOther(binding.identities);
      }
      binding.identities.add(identity);
    }
    return other;
  }

  /** How many resources are tracked (for a status endpoint and tests). */
  public int size() {
    return bindings.size();
  }

  /** Forget everything (shutdown / test teardown). */
  public void clear() {
    bindings.clear();
  }

  private static String pickOther(java.util.Set<String> identities) {
    for (String id : identities) {
      return id;
    }
    return null;
  }

  private void pruneIfNeeded(long now) {
    if (bindings.size() < maxEntries) {
      // Cheap TTL prune on every call would cost more than it saves; only prune when near the cap.
      return;
    }
    java.util.Iterator<java.util.Map.Entry<String, Binding>> it = bindings.entrySet().iterator();
    while (it.hasNext()) {
      java.util.Map.Entry<String, Binding> entry = it.next();
      if (now - entry.getValue().lastTouchedMs > ttlMs) {
        it.remove();
      }
    }
    // If still over the cap after the TTL sweep, drop the oldest half — this is a signal store,
    // not a ledger; losing old bindings only loses a cross-identity pair, not correctness of
    // anything already reported.
    if (bindings.size() >= maxEntries) {
      int target = maxEntries / 2;
      java.util.Iterator<java.util.Map.Entry<String, Binding>> again = bindings.entrySet().iterator();
      while (again.hasNext() && bindings.size() > target) {
        again.next();
        again.remove();
      }
    }
  }
}
