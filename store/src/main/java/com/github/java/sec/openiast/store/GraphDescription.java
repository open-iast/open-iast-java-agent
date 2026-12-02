package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** A shape described without computing slices: length, tree depth, fields, elements, sources. */
public final class GraphDescription {

  private final int length;
  private final int depth;
  private final List<String> fields;
  private final List<String> elements;
  private final List<String> sources;
  private final List<String> extra;

  public GraphDescription(
      int length, int depth, List<String> fields, List<String> elements, List<String> sources,
      List<String> extra) {
    this.length = length;
    this.depth = depth;
    this.fields = Collections.unmodifiableList(fields == null ? new ArrayList<String>() : fields);
    this.elements =
        Collections.unmodifiableList(elements == null ? new ArrayList<String>() : elements);
    this.sources = Collections.unmodifiableList(sources == null ? new ArrayList<String>() : sources);
    this.extra = Collections.unmodifiableList(extra == null ? new ArrayList<String>() : extra);
  }

  public int length() {
    return length;
  }

  public int depth() {
    return depth;
  }

  public List<String> fields() {
    return fields;
  }

  public List<String> elements() {
    return elements;
  }

  public List<String> sources() {
    return sources;
  }

  public List<String> extra() {
    return extra;
  }

  @Override
  public String toString() {
    return "GraphDescription{len=" + length + ", depth=" + depth + ", fields=" + fields
        + ", elements=" + elements + ", sources=" + sources + "}";
  }
}
