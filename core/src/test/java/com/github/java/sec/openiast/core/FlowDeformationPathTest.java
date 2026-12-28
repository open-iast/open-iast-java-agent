package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import com.github.cc11001100.weavergirl.api.taint.TaintPropagation;
import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.Provenance;
import com.github.java.sec.openiast.store.Store;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The deformation kinds whose step the flow path used to omit: a {@code String.format} render, a
 * {@code split} of a literal separator, and a container element carried through a {@code char[]}.
 *
 * <p>Each test drives the base helper exactly as a woven advice drives it (the unit test has no
 * agent, so the helper call stands in for the advice), then concatenates the derived value into a
 * SQL-shaped statement and records it at the sink. The assertion is on the recorded path, not just
 * on the finding: a flow whose path reads {@code KEEP} alone cannot answer "what was done to this
 * value on the way", which is the whole point of keeping the chain.
 */
class FlowDeformationPathTest {

  private static final String LABEL = "http.parameter:q";

  private StoreEngine engine;

  @BeforeEach
  void setUp() {
    engine = new StoreEngine(true, 0, null);
    engine.install();
    assertTrue(
        TaintBridge.hasPropagationObservers(),
        "install() must register the engine on the base's propagation seam");
  }

  @AfterEach
  void tearDown() {
    StoreEngine.uninstall();
    Taint.closeScope();
    assertFalse(
        TaintBridge.hasPropagationObservers(), "uninstall() must detach the seam again");
  }

  @Test
  void aFormatStepIsNamedOnThePath() {
    engine.begin("GET /format");
    Taint.openScope();
    String q = new String("1' OR '1'='1");
    Taint.tag(q, LABEL);
    engine.onSource(q, LABEL);

    // The JDK render a woven FormatAdvice describes: the template is clean text, the argument
    // carries the request value, and the offsets cannot be recovered.
    String formatted = String.format("SELECT id, name FROM users WHERE %s", q);
    TaintPropagation.propagateFormat(formatted, new Object[] {q});
    String sql = "SELECT id, name FROM users WHERE name = '" + formatted + "'";
    TaintPropagation.propagateConcat(
        sql, "SELECT id, name FROM users WHERE name = '", formatted, "'");

    assertTrue(Store.cellOf(sql).isTainted(), "the statement's cell carries the source");
    engine.onSink("sql", sql);
    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertEquals(1, flows.size(), "one flow");
    List<String> kinds = kindsOf(flows.get(0));
    assertTrue(
        kinds.contains("FORMAT"),
        "the path names the format step, not a bare KEEP: " + kinds);
    // The format step sits after the source and before the concatenation that built the statement.
    assertTrue(
        kinds.indexOf("FORMAT") > 0 && kinds.indexOf("FORMAT") < kinds.size() - 1,
        "the format step is between the source and the concat: " + kinds);
  }

  @Test
  void aSplitStepIsNamedOnThePath() {
    engine.begin("GET /split");
    Taint.openScope();
    String name = new String("1', OR '1'='1");
    Taint.tag(name, LABEL);
    engine.onSource(name, LABEL);

    // A literal separator: the pieces are exactly located in the receiver, which is the overload
    // the demo's firstToken() takes.
    String[] pieces = name.split(",");
    assertTrue(
        TaintPropagation.propagateSplitLiteral(pieces, name, ","),
        "the literal walk must locate every piece");
    String token = pieces[0];
    String sql = "SELECT id, name FROM users WHERE name = '" + token + "'";
    TaintPropagation.propagateConcat(
        sql, "SELECT id, name FROM users WHERE name = '", token, "'");

    assertTrue(Store.cellOf(sql).isTainted(), "the piece's source survives into the statement");
    engine.onSink("sql", sql);
    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertEquals(1, flows.size(), "one flow");
    List<String> kinds = kindsOf(flows.get(0));
    assertTrue(
        kinds.contains("SPLIT"),
        "the path names the split step that produced the piece: " + kinds);
    assertTrue(kinds.indexOf("SPLIT") > 0, "the split sits after the source: " + kinds);
  }

  @Test
  void aContainerElementStepIsNamedOnThePath() {
    engine.begin("GET /chars");
    Taint.openScope();
    String payload = new String("1'");
    Taint.tag(payload, LABEL);
    engine.onSource(payload, LABEL);
    // charAt/characters are registered in the request's number registry, which is where a woven
    // castore takes the element's origin from (the element is a primitive with no identity).
    TaintPropagation.propagateCharacterCodes(payload);

    // The woven shape: one castore per character, then the array read back into a string.
    char[] chars = new char[payload.length()];
    for (int i = 0; i < chars.length; i++) {
      chars[i] = payload.charAt(i);
      TaintPropagation.propagateElementWrite(chars, i, Integer.valueOf(chars[i]));
    }
    String built = new String(chars);
    TaintPropagation.propagateFromCharArray(built, chars, 0, chars.length);

    engine.onSink("sql", built);
    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertEquals(1, flows.size(), "one flow");
    List<String> kinds = kindsOf(flows.get(0));
    assertEquals("KEEP", kinds.get(0), "the path starts at the source's KEEP: " + kinds);
    assertEquals(
        "CONTAINER_READ",
        kinds.get(kinds.size() - 1),
        "the read out of the array is the newest step: " + kinds);
    for (int i = 1; i < kinds.size() - 1; i++) {
      assertEquals(
          "CONTAINER_WRITE",
          kinds.get(i),
          "every step between the source and the read is a container write: " + kinds);
    }
  }

  /** The op kinds on the flow's path, oldest first. */
  private static List<String> kindsOf(Flow flow) {
    List<String> kinds = new ArrayList<String>();
    for (Provenance.Step step : flow.provenance()) {
      kinds.add(step.getKind().name());
    }
    return kinds;
  }

  /**
   * A long container filled from ONE source must not grow a path node per slot.
   *
   * <p>The seam fires once per castore, and an array has no geometry in the store, so every slot
   * of the same value would answer the identical question. A 10 KB {@code char[]} is 10,000
   * nodes (~3.7 MB) for one request with no extra information; the store bounds it the way the
   * base bounds a repeated append — one step per (container, source).
   */
  @Test
  void oneSourceFillingManySlotsAddsOneStepNotOnePerSlot() {
    engine.begin("GET /bigchars");
    Taint.openScope();
    String payload = new String("aaaaaaaaaa");
    Taint.tag(payload, LABEL);
    engine.onSource(payload, LABEL);
    TaintPropagation.propagateCharacterCodes(payload);

    char[] chars = new char[40];
    for (int i = 0; i < chars.length; i++) {
      chars[i] = payload.charAt(i % payload.length());
      TaintPropagation.propagateElementWrite(chars, i, Integer.valueOf(chars[i]));
    }
    String built = new String(chars);
    TaintPropagation.propagateFromCharArray(built, chars, 0, chars.length);

    engine.onSink("sql", built);
    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertEquals(1, flows.size());
    List<String> kinds = kindsOf(flows.get(0));
    int writes = 0;
    for (String kind : kinds) {
      if ("CONTAINER_WRITE".equals(kind)) {
        writes++;
      }
    }
    assertEquals(
        1,
        writes,
        "40 slots of one source are one bounded step, not forty: " + kinds);
  }
}
