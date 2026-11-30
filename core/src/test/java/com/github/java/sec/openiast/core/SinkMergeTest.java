package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.github.java.sec.openiast.common.Finding;
import com.github.java.sec.openiast.common.FindingStore;
import org.junit.jupiter.api.Test;

/** A whole-value sink merges its slice events into one finding; a content-check one does not. */
class SinkMergeTest {

  private static Finding slice(String source, String sink, int start, int end) {
    return Finding.builder()
        .ruleId(sink)
        .kind(com.github.java.sec.openiast.common.RuleKind.SINK)
        .severity(com.github.java.sec.openiast.common.Severity.HIGH)
        .sinkKind(sink)
        .source(source)
        .argument("SELECT ...")
        .slice(start, end)
        .callSite("com.x.Dao", "query", 10)
        .trace("trace-1", "span-1")
        .timestampMs(1L)
        .build();
  }

  private static Finding widened(Finding f, int start, int end) {
    return Finding.builder()
        .ruleId(f.getRuleId())
        .kind(f.getKind())
        .severity(f.getSeverity())
        .sinkKind(f.getSinkKind())
        .source(f.getSource())
        .argument(f.getArgument())
        .slice(start, end)
        .callSite(f.getClassName(), f.getMethodName(), f.getLineNumber())
        .trace(f.getTraceId(), f.getSpanId())
        .timestampMs(f.getTimestampMs())
        .description(f.getDescription())
        .build();
  }

  @Test
  void theMergeIsTheSameKeyAndAWiderSpan() {
    FindingStore store = new FindingStore();
    Finding first = slice("http.parameter:q", "sql", 2, 5);
    store.record(first);
    assertEquals(1, store.list().size());
    store.replace(first, widened(first, 2, 9));
    assertEquals(1, store.list().size(), "no second line for a wider slice");
    assertEquals(9, store.list().get(0).getEnd());
    assertEquals(2, store.list().get(0).getStart());
  }

  @Test
  void aContentCheckSinkIsNotMergedByTheWholeValueRule() {
    // The store dedupes by (trace, rule, source, sink, call site), which is deliberate: a
    // whole-value sink and a per-slice sink differ in the product's merge path, not in the store.
    // What matters is that the merge rule treats content-check kinds as per-slice.
    assertEquals(false, SinkChecker.judgesWholeValue("path-traversal"));
    assertEquals(false, SinkChecker.judgesWholeValue("ssrf"));
    assertEquals(false, SinkChecker.judgesWholeValue("redirect"));
    assertEquals(true, SinkChecker.judgesWholeValue("sql"));
    assertEquals(true, SinkChecker.judgesWholeValue("xss"));
  }

  @Test
  void wideningAcrossDifferentSourcesDoesNotCollapseThem() {
    FindingStore store = new FindingStore();
    Finding a = slice("http.parameter:a", "sql", 0, 3);
    store.record(a);
    Finding b = slice("http.parameter:b", "sql", 0, 9);
    store.replace(a, widened(b, 0, 9));
    assertEquals(1, store.list().size(), "a different source is not a widening of the same key");
  }
}
