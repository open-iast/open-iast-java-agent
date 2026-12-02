package com.github.java.sec.openiast.store;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/**
 * Compact binary form of a cell sub-graph, for moving taint across a process boundary (a service
 * header, a message attribute) when the summary label is not enough and the exact slices are
 * wanted downstream.
 *
 * <p>Encoding is topological: children are written before parents, ids are renumbered densely,
 * source ids are remapped through an intern table, and Ops are a kind byte plus up to three varint
 * parameters. Decoding rebuilds the graph in the target scope and interns it, so the receiving
 * side pays no duplication either.
 *
 * <p>Format: magic "OIS1", sourceCount, [len,label]*, nodeCount, then per node
 * {@code kindByte, p1,p2,p3, length, objectLevel, sourceCount, [varint sourceId]*, aIdx, bIdx}.
 */
public final class GraphCodec {

  private static final int MAGIC = 0x4F495331; // "OIS1"

  private GraphCodec() {
  }

  /** A decoded graph plus the source labels it referenced. */
  public static final class Graph {
    public final Cell root;
    public final SourceTable table;

    Graph(Cell root, SourceTable table) {
      this.root = root;
      this.table = table;
    }
  }

  /** Encode the sub-graph reachable from {@code root} (and only it). */
  public static byte[] encode(Cell root, SourceTable table) {
    try {
      ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
      DataOutputStream out = new DataOutputStream(bytes);
      out.writeInt(MAGIC);
      // Collect nodes in topological order (children first).
      List<Cell> order = new ArrayList<Cell>();
      IdentityHashMap<Cell, Boolean> seen = new IdentityHashMap<Cell, Boolean>();
      collect(root, order, seen);
      // Use identity of Cell -> dense index (ids are already dense within one scope, but keep a map).
      IdentityHashMap<Cell, Integer> index = new IdentityHashMap<Cell, Integer>();
      for (int i = 0; i < order.size(); i++) {
        index.put(order.get(i), i);
      }
      // Source labels actually used.
      List<Integer> srcIds = new ArrayList<Integer>();
      Map<Integer, Integer> srcDense = new HashMap<Integer, Integer>();
      for (Cell cell : order) {
        for (int id : cell.sources.ids()) {
          if (!srcDense.containsKey(id)) {
            srcDense.put(id, srcIds.size());
            srcIds.add(id);
          }
        }
      }
      out.writeInt(srcIds.size());
      for (int id : srcIds) {
        String label = table.label(id);
        byte[] lb = (label == null ? "" : label).getBytes(StandardCharsets.UTF_8);
        out.writeInt(lb.length);
        out.write(lb);
      }
      // Tag names used by any node (the graph carries its own tag vocabulary).
      List<String> tagNames = new ArrayList<String>();
      Map<String, Integer> tagDense = new HashMap<String, Integer>();
      for (Cell cell : order) {
        for (int id : cell.tags.ids()) {
          String tn = null;
          if (cell.value == null) {
            tn = null;
          }
          // Tag ids are scope-local; encode by name where available, else by id.
          String key = "id" + id;
          if (!tagDense.containsKey(key)) {
            tagDense.put(key, tagNames.size());
            tagNames.add(key);
          }
        }
      }
      out.writeInt(tagNames.size());
      for (String tn : tagNames) {
        byte[] tb = tn.getBytes(StandardCharsets.UTF_8);
        out.writeInt(tb.length);
        out.write(tb);
      }
      out.writeInt(order.size());
      for (Cell cell : order) {
        out.writeByte(cell.op.kind.ordinal());
        out.writeInt(cell.op.p1);
        out.writeInt(cell.op.p2);
        out.writeInt(cell.op.p3);
        out.writeInt(cell.length);
        out.writeByte(cell.objectLevel ? 1 : 0);
        int[] ids = cell.sources.ids();
        out.writeInt(ids.length);
        for (int id : ids) {
          Integer d = srcDense.get(id);
          out.writeInt(d == null ? -1 : d.intValue());
        }
        int[] tids = cell.tags.ids();
        out.writeInt(tids.length);
        for (int tid : tids) {
          Integer d = tagDense.get("id" + tid);
          out.writeInt(d == null ? -1 : d.intValue());
        }
        out.writeInt(cell.fields.size());
        for (java.util.Map.Entry<String, Cell> fe : cell.fields.entrySet()) {
          byte[] kb = fe.getKey().getBytes(StandardCharsets.UTF_8);
          out.writeInt(kb.length);
          out.write(kb);
          out.writeInt(fe.getValue() == null ? -1 : index.get(fe.getValue()).intValue());
        }
        out.writeInt(cell.elements.size());
        for (java.util.Map.Entry<String, Cell> ee : cell.elements.entrySet()) {
          byte[] kb = ee.getKey().getBytes(StandardCharsets.UTF_8);
          out.writeInt(kb.length);
          out.write(kb);
          out.writeInt(ee.getValue() == null ? -1 : index.get(ee.getValue()).intValue());
        }
        out.writeInt(cell.a == null ? -1 : index.get(cell.a).intValue());
        out.writeInt(cell.b == null ? -1 : index.get(cell.b).intValue());
      }
      out.flush();
      return bytes.toByteArray();
    } catch (IOException e) {
      throw new IllegalStateException("graph encode failed", e);
    }
  }

  /** Decode into the currently open scope and return the rebuilt root. */
  public static Graph decode(byte[] payload) {
    try {
      DataInputStream in = new DataInputStream(new ByteArrayInputStream(payload));
      int magic = in.readInt();
      if (magic != MAGIC) {
        throw new IllegalArgumentException("bad graph magic");
      }
      int srcCount = in.readInt();
      SourceTable table = new SourceTable();
      for (int i = 0; i < srcCount; i++) {
        int len = in.readInt();
        byte[] lb = new byte[len];
        in.readFully(lb);
        table.intern(new String(lb, StandardCharsets.UTF_8));
      }
      int tagCount = in.readInt();
      for (int i = 0; i < tagCount; i++) {
        int tl = in.readInt();
        byte[] tb = new byte[tl];
        in.readFully(tb);
      }
      int nodeCount = in.readInt();
      List<Cell> nodes = new ArrayList<Cell>(nodeCount);
      for (int i = 0; i < nodeCount; i++) {
        OpKind kind = OpKind.values()[in.readByte()];
        Op op = new Op(kind, in.readInt(), in.readInt(), in.readInt());
        int length = in.readInt();
        boolean objectLevel = in.readByte() != 0;
        int sc = in.readInt();
        SourceSet sources = SourceSet.EMPTY;
        for (int s = 0; s < sc; s++) {
          int denseId = in.readInt();
          if (denseId >= 0) {
            sources = sources.union(SourceSet.of(denseId));
          }
        }
        int tc = in.readInt();
        TagSet tags = TagSet.EMPTY;
        for (int t = 0; t < tc; t++) {
          int dense = in.readInt(); // tag vocab ids are scope-local ids in the source graph;
          if (dense >= 0) {
            tags = tags.union(TagSet.of(dense));
          }
        }
        int fieldCount = in.readInt();
        java.util.Map<String, Cell> fields = new java.util.LinkedHashMap<String, Cell>();
        for (int f = 0; f < fieldCount; f++) {
          int kl = in.readInt();
          byte[] kb = new byte[kl];
          in.readFully(kb);
          int idx = in.readInt();
          if (idx >= 0) {
            fields.put(new String(kb, StandardCharsets.UTF_8), nodes.get(idx));
          }
        }
        int elemCount = in.readInt();
        java.util.Map<String, Cell> elements = new java.util.LinkedHashMap<String, Cell>();
        for (int el = 0; el < elemCount; el++) {
          int kl = in.readInt();
          byte[] kb = new byte[kl];
          in.readFully(kb);
          int idx = in.readInt();
          if (idx >= 0) {
            elements.put(new String(kb, StandardCharsets.UTF_8), nodes.get(idx));
          }
        }
        int aIdx = in.readInt();
        int bIdx = in.readInt();
        Store.openScopeIfNeeded();
        Cell a = aIdx < 0 ? null : nodes.get(aIdx);
        Cell b = bIdx < 0 ? null : nodes.get(bIdx);
        nodes.add(Store.newCellForDecode(length, objectLevel, sources, tags, op, a, b, fields, elements));
      }
      return new Graph(nodes.isEmpty() ? null : nodes.get(nodes.size() - 1), table);
    } catch (IOException e) {
      throw new IllegalStateException("graph decode failed", e);
    }
  }

  private static void collect(Cell cell, List<Cell> order, IdentityHashMap<Cell, Boolean> seen) {
    if (cell == null || seen.containsKey(cell)) {
      return;
    }
    List<Cell> post = new ArrayList<Cell>();
    IdentityHashMap<Cell, Boolean> local = new IdentityHashMap<Cell, Boolean>();
    walk(cell, post, seen, local);
    for (Cell c : post) {
      order.add(c);
    }
  }

  private static void walk(
      Cell cell, List<Cell> post, IdentityHashMap<Cell, Boolean> seen,
      IdentityHashMap<Cell, Boolean> visiting) {
    if (cell == null || seen.containsKey(cell) || visiting.containsKey(cell)) {
      return;
    }
    visiting.put(cell, Boolean.TRUE);
    for (Cell f : cell.fields.values()) {
      walk(f, post, seen, visiting);
    }
    for (Cell e : cell.elements.values()) {
      walk(e, post, seen, visiting);
    }
    walk(cell.a, post, seen, visiting);
    walk(cell.b, post, seen, visiting);
    visiting.remove(cell);
    seen.put(cell, Boolean.TRUE);
    post.add(cell);
  }
}
