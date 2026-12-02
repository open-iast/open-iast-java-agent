package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Graph codec: encode a sub-graph, decode it in a fresh scope, and expand the same slices. */
class GraphCodecTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  private static String ranges(List<Range> rs) {
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }

  @Test
  void aConcatGraphRoundTrips() {
    String old = "SELECT x WHERE id = ";
    Store.tag(old, "base");
    String q = "' OR 1=1";
    Store.tag(q, "q");
    String full = old + q;
    Store.append(old, full, q, old.length());
    Cell root = Store.cellOf(full);
    String expected = ranges(Store.ranges(full));
    SourceTable table = new SourceTable();
    table.intern("base");
    table.intern("q");
    byte[] payload = GraphCodec.encode(root, table);
    assertTrue(payload.length > 0);

    Store.closeScope();
    Store.openScope();
    GraphCodec.Graph graph = GraphCodec.decode(payload);
    assertNotNull(graph.root);
    assertEquals(expected, expandRange(graph));
  }

  @Test
  void aSubsetGraphRoundTrips() {
    String src = "abcdefghij";
    Store.tag(src, "p");
    String sub = src.substring(3, 7);
    Store.subset(src, sub, 3, 7);
    Cell root = Store.cellOf(sub);
    SourceTable table = new SourceTable();
    table.intern("p");
    byte[] payload = GraphCodec.encode(root, table);

    Store.closeScope();
    Store.openScope();
    GraphCodec.Graph graph = GraphCodec.decode(payload);
    assertEquals("[0,4)", expandRange(graph));
  }

  private static String expandRange(GraphCodec.Graph graph) {
    List<Range> rs = Expander.expand(graph.root, graph.table, 4096, TaintGraph.MAX_SLICES);
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }

  @Test
  void tagsAndFieldsSurviveTheRoundTrip() {
    Object holder = new Object();
    String field = "42 OR 1=1";
    Store.tag(field, "q");
    Store.tagValues(field, "untrusted");
    Store.writeField(holder, "id", Store.cellOf(field));
    Cell root = Store.cellOf(holder);
    String before = expandRange(new GraphCodec.Graph(root, currentTable()));
    byte[] payload = GraphCodec.encode(root, currentTable());
    Store.closeScope();
    Store.openScope();
    GraphCodec.Graph graph = GraphCodec.decode(payload);
    String after = expandRange(graph);
    assertEquals(before, after);
    assertTrue(after.contains("["));
  }

  private static SourceTable currentTable() {
    SourceTable t = new SourceTable();
    t.intern("q");
    return t;
  }
}
