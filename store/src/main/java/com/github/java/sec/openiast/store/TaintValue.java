package com.github.java.sec.openiast.store;

/**
 * A logical data identity. The same request value can appear as several JVM objects (a
 * {@code String.valueOf} copy, a {@code new String(chars)} round trip, a per-method rebuild); they
 * should not each carry their own source and tag tables. A {@code TaintValue} is that shared
 * identity: one row per logical datum per request, referenced by every shape that carries it.
 *
 * <p>This is the top layer of the "store references, not values" idea: the store's unit is no
 * longer the JVM object but the logical datum, so N objects holding the same logical data cost one
 * source set, one tag set, and N pointers.
 */
public final class TaintValue {

  /** Pool-assigned id within the request scope. */
  public final int id;
  /** A human name for diagnostics (a parameter name, a rule id), never used in equality. */
  public final String name;
  public final SourceSet sources;
  public final TagSet tags;

  TaintValue(int id, String name, SourceSet sources, TagSet tags) {
    this.id = id;
    this.name = name;
    this.sources = sources == null ? SourceSet.EMPTY : sources;
    this.tags = tags == null ? TagSet.EMPTY : tags;
  }

  TaintValue withSources(SourceSet next) {
    return new TaintValue(id, name, next, tags);
  }

  TaintValue withTags(TagSet next) {
    return new TaintValue(id, name, sources, next);
  }

  @Override
  public String toString() {
    return "TaintValue#" + id + "{" + name + ", src=" + sources.size() + ", tags=" + tags.size()
        + "}";
  }
}
