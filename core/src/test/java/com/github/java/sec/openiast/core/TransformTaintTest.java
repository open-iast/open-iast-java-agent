package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintRange;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Transform boundaries: a rebuilt value keeps "tainted" but stops claiming stale offsets. */
class TransformTaintTest {

  @BeforeEach
  void open() {
    Taint.openScope();
  }

  @AfterEach
  void close() {
    Taint.closeScope();
  }

  @Test
  void propagateWholeCopiesEverySourceOntoTheOutput() {
    String input = new String("abc");
    Taint.tag(input, "http.parameter:q");
    String output = new String("transformed");
    List<String> copied = TransformTaint.propagateWhole(input, output);
    assertEquals(1, copied.size());
    assertTrue(Taint.isTainted(output));
    assertEquals("http.parameter:q", Taint.sources(output).get(0));
  }

  @Test
  void staleSpanKeepsTaintedButCollapsesToWholeValue() {
    String value = new String("a-b-c-d");
    Taint.tag(value, "http.parameter:q");
    List<TaintRange> before = Taint.ranges(value);
    assertEquals(1, before.size());
    TransformTaint.keepAsStaleSpan(value);
    List<TaintRange> after = Taint.ranges(value);
    assertEquals(1, after.size());
    assertEquals(0, after.get(0).getStart());
    assertEquals(value.length(), after.get(0).getEnd());
  }

  @Test
  void remapByContainmentFallsBackToWholeOnAnUnexplainedChange() {
    String input = new String("secret");
    Taint.tag(input, "http.parameter:q");
    List<int[]> spans = TransformTaint.remapByContainment(input, "XXXXXX");
    assertEquals(1, spans.size());
    assertEquals(0, spans.get(0)[0]);
    assertEquals(6, spans.get(0)[1]);
  }

  @Test
  void remapByContainmentTracksASurvivingRun() {
    String input = new String("xxSECRETyy");
    Taint.tag(input, "http.parameter:q");
    List<int[]> spans = TransformTaint.remapByContainment(input, "SECRET");
    assertEquals(1, spans.size());
    assertEquals(0, spans.get(0)[0]);
    assertEquals(6, spans.get(0)[1]);
  }

  @Test
  void clearDropsTheMark() {
    String value = new String("x");
    Taint.tag(value, "http.parameter:q");
    assertTrue(TransformTaint.clear(value));
    assertTrue(!Taint.isTainted(value));
  }
}
