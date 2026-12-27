package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.tracing.SpanContext;
import com.github.cc11001100.weavergirl.api.tracing.Tracer;
import com.github.cc11001100.weavergirl.testkit.PluginTestHarness;
import com.github.java.sec.openiast.common.Finding;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The same request, replayed three times, must produce the same finding every time.
 *
 * <p>The bench and the demo both assert on findings, so a run-to-run wobble is indistinguishable
 * from an engine defect: a case that reports twice out of three looks like a real gap in the
 * report and sends the investigation after the wrong thing. Two different mechanisms could make
 * that happen, and this test pins both:
 *
 * <ul>
 *   <li><b>Sampling.</b> The base's adaptive sampling halves hook invocations under load unless
 *       {@code adaptiveSampling: false} is pinned in the deployment's YAML. The demo pins it; the
 *       test that reads the demo's YAML ({@code DemoConfigDeterminismTest}) is what keeps the pin
 *       from being dropped silently.
 *   <li><b>Cross-request state.</b> The engine keeps a per-thread trace, a store scope, a merged
 *       finding set and the base's mark space. A replay on the same thread is exactly the shape
 *       that leaks them: the second request either records into the first one's graph or finds
 *       nothing because the first request's marks were still in place.
 * </ul>
 *
 * <p>Each replay opens its own span, the way the base's servlet plugin does for a real request
 * (that span is what gives the finding its trace id, so three replays are three distinct
 * requests and are not folded into one by the store's de-duplication).
 */
class ReplayDeterminismTest {

  @TempDir File tempDir;

  /** The sink the rule names; woven by the harness. */
  static final class Writer {
    static String last;

    String write(String text) {
      last = text;
      return "wrote:" + text;
    }
  }

  private static final String SOURCE = "http.parameter:q";
  private static final int REPLAYS = 3;

  @Test
  void theSameRequestReportsTheSameSinkEveryTime() throws Exception {
    File rules = new File(tempDir, "rules.yml");
    Files.write(
        rules.toPath(),
        ("sinks:\n"
                + "  - id: xss\n"
                + "    className: com.github.java.sec.openiast.core.ReplayDeterminismTest$Writer\n"
                + "    methodName: write\n"
                + "    sinkKind: xss\n"
                + "    severity: HIGH\n"
                + "    arguments: [0]\n")
            .getBytes(StandardCharsets.UTF_8));

    PluginTestHarness harness;
    try {
      harness = PluginTestHarness.create();
    } catch (IllegalStateException cannotAttach) {
      assumeTrue(false, "JVM forbids self-attachment: " + cannotAttach.getMessage());
      return;
    }

    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness
          .config("open-iast", "rulesPath", rules.getAbsolutePath())
          .install(plugin)
          .weave(Writer.class);

      List<List<Finding>> perReplay = new ArrayList<List<Finding>>();
      for (int replay = 0; replay < REPLAYS; replay++) {
        int before = plugin.store().list().size();
        // A real request owns a span (the servlet plugin starts one) and a taint scope; the
        // finding's trace id comes from the span and keeps the three replays apart.
        SpanContext span = Tracer.startSpan("GET /replay");
        assertNotNull(span, "a replay begins with a request span");
        int scoped;
        try {
          Taint.openScope();
          String tainted = new String("payload");
          Taint.tag(tainted, SOURCE);
          new Writer().write(tainted);
        } finally {
          Taint.closeScope();
          Tracer.endSpan("GET /replay", null);
        }
        List<Finding> after = plugin.store().list();
        scoped = after.size() - before;
        assertEquals(
            1,
            scoped,
            "replay " + replay + " must add exactly one finding, not zero and not several");
        perReplay.add(slice(after, before, after.size()));
      }

      // Every replay names the same sink set: the same rule, kind, source and slice.
      List<String> expected = describe(perReplay.get(0));
      for (int replay = 1; replay < REPLAYS; replay++) {
        assertEquals(
            expected,
            describe(perReplay.get(replay)),
            "replay " + replay + " reports a different sink set than replay 0");
      }

      // Three distinct requests are three findings: the store must not fold them into one, and it
      // must not lose one of them to cross-request state either.
      assertEquals(REPLAYS, plugin.store().list().size(), "one finding per replay, none merged away");
      assertTrue(perReplay.get(0).get(0).getLineNumber() >= 0, "the caller's line, not -1");
    } finally {
      harness.close();
    }
  }

  /**
   * A deployment with no APM span: the same request replayed three times must still report three
   * findings.
   *
   * <p>An agent that is not paired with an APM product has no {@code traceparent} to continue and
   * no span of its own, so the finding has no trace id. The store's de-duplication key then falls
   * back to the empty trace, and every replay collapses into the first one forever — the second
   * and third request are silently swallowed. That is the failure this test pins: the request
   * identity must come from the taint scope the base opens per request (the same identity the
   * collector already falls back to when there is no span), not from a trace id that may not exist.
   */
  @Test
  void aReplayWithoutASpanStillReportsEachRequest() throws Exception {
    File rules = new File(tempDir, "rules.yml");
    Files.write(
        rules.toPath(),
        ("sinks:\n"
                + "  - id: xss\n"
                + "    className: com.github.java.sec.openiast.core.ReplayDeterminismTest$Writer\n"
                + "    methodName: write\n"
                + "    sinkKind: xss\n"
                + "    severity: HIGH\n"
                + "    arguments: [0]\n")
            .getBytes(StandardCharsets.UTF_8));

    PluginTestHarness harness;
    try {
      harness = PluginTestHarness.create();
    } catch (IllegalStateException cannotAttach) {
      assumeTrue(false, "JVM forbids self-attachment: " + cannotAttach.getMessage());
      return;
    }

    OpenIastPlugin plugin = new OpenIastPlugin();
    try {
      harness
          .config("open-iast", "rulesPath", rules.getAbsolutePath())
          .install(plugin)
          .weave(Writer.class);

      for (int replay = 0; replay < REPLAYS; replay++) {
        int before = plugin.store().list().size();
        // No span: this is a bare taint scope, exactly what a JVM without an APM agent has.
        Tracer.clearCurrentSpan();
        try {
          Taint.openScope();
          String tainted = new String("payload");
          Taint.tag(tainted, SOURCE);
          new Writer().write(tainted);
        } finally {
          Taint.closeScope();
        }
        assertEquals(
            1,
            plugin.store().list().size() - before,
            "replay "
                + replay
                + " was swallowed: a later request with no trace id was folded into an earlier "
                + "one by the store's de-duplication");
      }
      assertEquals(REPLAYS, plugin.store().list().size(), "one finding per request");
    } finally {
      harness.close();
    }
  }

  private static List<Finding> slice(List<Finding> findings, int from, int to) {
    return new ArrayList<Finding>(findings.subList(from, to));
  }

  private static List<String> describe(List<Finding> findings) {
    List<String> out = new ArrayList<String>();
    for (Finding f : findings) {
      out.add(
          f.getRuleId()
              + '|' + f.getSinkKind()
              + '|' + f.getSource()
              + '|' + f.getStart()
              + '-' + f.getEnd()
              + '|' + f.getClassName() + '.' + f.getMethodName());
    }
    java.util.Collections.sort(out);
    return out;
  }
}
