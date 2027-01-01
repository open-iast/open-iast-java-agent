package com.github.java.sec.openiast.api;

/**
 * The deformation chain one sink hit came through, published for a second plugin to read.
 *
 * <p>The core plugin computes the chain as a by-product of the flow it records
 * ({@code StoreEngine.onBaseFinding} → {@code Flow.provenance()}); the collector plugin ships it
 * with the finding. The two plugins are separate jars in separate class loaders, and the base's
 * observer contract is a set of scalar arguments ({@code sourceLabel, sinkKind, argument, start,
 * end}) — there is no object on that seam to hang a richer payload on. This class is that seam:
 * it lives in the package the core exports, so both plugins speak the same {@code Class} and this
 * thread-local is the hand-off.
 *
 * <p>Ordering: the base walks one list of observers per emit. The core's listener records into
 * this slot before the collector's observer reads it — the core's listener is the one that sees
 * a value reaching a sink, and it runs first because the collector depends on the core
 * ({@code plugin.depends}) and the dependency sorts its init ahead. A missed read is a null
 * field, never a wrong one: {@link #pathFor} matches the identity of the hit exactly, and a slot
 * left by an earlier emit does not answer for a different one.
 *
 * <p>The slot is single and per-thread on purpose. The write and the read happen inside one
 * synchronous emit on the request thread, so a list would only accumulate a request's whole sink
 * history for one lookup. It is cleared when the request's trace closes ({@code StoreEngine.end}).
 *
 * @since 0.1.0
 */
public final class PropagationChain {

  /** One recorded hit: which sink, which source, which slice of the rendered argument. */
  private static final class Hit {
    final String sink;
    final String source;
    final int start;
    final int end;
    final String path;

    Hit(String sink, String source, int start, int end, String path) {
      this.sink = sink;
      this.source = source;
      this.start = start;
      this.end = end;
      this.path = path;
    }

    boolean matches(String sinkKind, String sourceLabel, int start, int end) {
      return this.start == start
          && this.end == end
          && (sink == null ? sinkKind == null : sink.equals(sinkKind))
          && (source == null ? sourceLabel == null : source.equals(sourceLabel));
    }
  }

  private static final ThreadLocal<Hit> LAST = new ThreadLocal<Hit>();

  private PropagationChain() {}

  /**
   * Publish the chain for the sink hit the current emit describes. Called by the core plugin when
   * it records the flow, with the very arguments the base passes to every observer — the collector
   * receives the same tuple, which is what makes {@link #pathFor} an exact match and not a guess.
   *
   * @param sinkKind the sink label the base is reporting
   * @param sourceLabel the source label of the slice being reported
   * @param start the slice's first index in the rendered argument
   * @param end the slice's end index
   * @param path the chain, as {@code Provenance.format} renders it ({@code KEEP -> TRIM -> CONCAT});
   *     an empty string means "recorded, no deformation"; {@code null} clears the slot
   */
  public static void record(
      String sinkKind, String sourceLabel, int start, int end, String path) {
    if (path == null) {
      LAST.remove();
      return;
    }
    // An empty path is a real answer — the value reached the sink without any recorded edit, which
    // is what a source handed straight to a sink looks like (and exactly what the flow file writes
    // as "path":""). Only null, "no chain to publish", clears the slot. The difference reaches the
    // wire: "" means the core recorded this hit and found no deformation; null means no core
    // recorded anything for it.
    LAST.set(new Hit(sinkKind, sourceLabel, start, end, path));
  }

  /**
   * The chain for this exact hit, or {@code null} when the core did not publish one (it is not
   * loaded, the store is disabled, the value carried no source) or the last published hit was a
   * different one.
   *
   * @param sinkKind the sink label the base is reporting
   * @param sourceLabel the source label of the slice being reported
   * @param start the slice's first index in the rendered argument
   * @param end the slice's end index
   * @return the chain, or {@code null}
   */
  public static String pathFor(String sinkKind, String sourceLabel, int start, int end) {
    Hit hit = LAST.get();
    if (hit == null || !hit.matches(sinkKind, sourceLabel, start, end)) {
      return null;
    }
    return hit.path;
  }

  /** Drop the slot: the request whose trace was just reported cannot answer for the next one. */
  public static void reset() {
    LAST.remove();
  }
}
