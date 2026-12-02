package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.List;

/**
 * A source with its derivation history: which request input it came from, and if it was derived
 * (a decode re-exposed it, a re-tag renamed it) the step before. The base's source is a flat
 * label; this records the lineage so a report can say "this reached the sink as the decoded form
 * of {@code http.parameter:token}".
 *
 * <p>Sources are interned by label within a request; derivation is recorded as a parent pointer,
 * so a derived source costs one small node, never a copied label list.
 */
public final class SourceRef {

  /** Pool-assigned id within the scope's source table. */
  public final int id;
  public final String label;
  /** The source this was derived from (null for a request input). */
  public final SourceRef parent;
  /** The derivation step's name ({@code "decode"}, {@code "retag", ...}); empty for a root. */
  public final String via;

  SourceRef(int id, String label, SourceRef parent, String via) {
    this.id = id;
    this.label = label;
    this.parent = parent;
    this.via = via == null ? "" : via;
  }

  /** The full lineage root -> this, for a diagnostic report. */
  public List<String> lineage() {
    List<String> out = new ArrayList<String>();
    for (SourceRef s = this; s != null; s = s.parent) {
      out.add(s.via.isEmpty() ? s.label : (s.label + " via " + s.via));
    }
    java.util.Collections.reverse(out);
    return out;
  }

  @Override
  public String toString() {
    return label + (parent == null ? "" : " (from " + parent.label + " via " + via + ")");
  }
}
