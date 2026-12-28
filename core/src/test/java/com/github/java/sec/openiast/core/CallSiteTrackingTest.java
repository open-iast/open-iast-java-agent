package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.interceptor.InterceptorDefinition;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.util.ThreadStacks;
import com.github.java.sec.openiast.common.Finding;
import com.github.java.sec.openiast.common.FindingStore;
import com.github.java.sec.openiast.common.RuleSet;
import com.github.java.sec.openiast.common.SinkCatalog;
import com.github.java.sec.openiast.common.SourceCatalog;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A finding must name the application method that called the sink, with its real line number.
 *
 * <p>The base offers a lazy call-site capture ({@link InterceptorDefinition#withCallSiteTracking}
 * plus {@link MethodInvocation#getCallerClass()} / {@code getCallerLineNumber()}) that walks the
 * stack once, at the invocation, and only when the definition asked for it. A hook that skips that
 * and instead builds its own {@code Throwable} on every sink hit pays for a full trace even on
 * sinks that never report, and (measured on a base sink whose advice sits a frame away) can land
 * on the wrapper rather than the application.
 *
 * <p>Each case runs on its own reporter and store: a finding's dedupe key is (trace, rule, source,
 * sink, call site) and every case here reaches the same synthetic call site, so a shared store
 * would fold later cases into the first one.
 */
class CallSiteTrackingTest {

  @BeforeEach
  void open() {
    Taint.openScope();
  }

  @AfterEach
  void close() {
    Taint.closeScope();
    TaintTagStore.clearThread();
    CallSiteTracker.clearThread();
  }

  /** A sink invocation whose caller fields the base's deferred resolver would have filled. */
  private static MethodInvocation invocationOf(Object tainted) {
    MethodInvocation invocation =
        new MethodInvocation(CallSiteTrackingTest.class, "call", null, new Object[] {tainted});
    // Stand in for the advice's resolver: the class the sink call came from, its method, and a
    // line that is not the placeholder -1. A real -javaagent run gets these from the stack walk;
    // an in-process test has to set them, and what is under test is that the interceptor reads
    // them rather than walking the stack again.
    invocation.setCaller(Application.class, "handle", 41);
    return invocation;
  }

  private static Finding oneFinding(String ruleId, String sinkKind, String taintedText) {
    FindingStore store = new FindingStore();
    FindingReporter reporter =
        new FindingReporter(
            RuleSet.empty(),
            SinkCatalog.defaults(),
            SourceCatalog.of(Collections.<com.github.java.sec.openiast.common.SourceEntry>emptyList()),
            store);
    BaseFindingListener listener = BaseFindingListener.install(reporter);
    try {
      SinkInterceptor sink =
          new SinkInterceptor(
              ruleId,
              sinkKind,
              Collections.<TaintPosition>emptyList(),
              SinkCatalog.defaults(),
              reporter);
      String tainted = new String(taintedText);
      Taint.tag(tainted, "http.parameter:q");
      sink.after(invocationOf(tainted));
      List<Finding> findings = store.list();
      assertFalse(findings.isEmpty(), "the tainted value needs to reach a sink to test the call site");
      return findings.get(0);
    } finally {
      BaseFindingListener.uninstall(listener);
    }
  }

  @Test
  void theFindingNamesTheCallerTheInvocationAlreadyKnows() {
    Finding finding = oneFinding("sql-injection", "sql", "x");

    assertEquals(Application.class.getName(), finding.getClassName(),
        "the caller the invocation carried, not a frame found by a second stack walk");
    assertEquals("handle", finding.getMethodName());
    assertTrue(finding.getLineNumber() >= 0, "the line is the caller's, not the -1 placeholder");
  }

  @Test
  void aFindingWithoutAnCapturedCallerStillReports() {
    // Nothing set the caller fields: the resolver never ran, or the call came from a place a
    // caller cannot be named for. The finding must still be built; it just carries no call site.
    FindingStore store = new FindingStore();
    FindingReporter reporter =
        new FindingReporter(
            RuleSet.empty(),
            SinkCatalog.defaults(),
            SourceCatalog.of(Collections.<com.github.java.sec.openiast.common.SourceEntry>emptyList()),
            store);
    BaseFindingListener listener = BaseFindingListener.install(reporter);
    try {
      SinkInterceptor sink =
          new SinkInterceptor(
              "sql-injection",
              "sql",
              Collections.<TaintPosition>emptyList(),
              SinkCatalog.defaults(),
              reporter);
      String tainted = new String("y");
      Taint.tag(tainted, "http.parameter:q");
      // No setCaller: the invocation's caller fields stay null/0/null.
      sink.after(new MethodInvocation(CallSiteTrackingTest.class, "call", null, new Object[] {tainted}));
      assertEquals(1, store.list().size());
    } finally {
      BaseFindingListener.uninstall(listener);
    }
  }

  /**
   * A sink woven into a method's own body fires at that method's entry, where the class file has
   * no line number: the first application frame of the emit is the sink method itself with
   * {@code -1}. Measured on the demo, so the frames here are the real ones from that run.
   */
  @Test
  void aFallbackWalkSkipsALineLessSinkFrameToTheRealCallSite() {
    StackTraceElement[] measured = {
        new StackTraceElement("com.example.openiast.demo.ResponseWriterBean", "write", null, -1),
        new StackTraceElement("com.example.openiast.demo.VulnerableServlet", "service", null, 47),
    };

    StackTraceElement caller = BaseFindingListener.callerFrame(measured);

    assertEquals("service", caller.getMethodName(),
        "the sink's own -1 entry frame is not a call site a developer can navigate to");
    assertEquals(47, caller.getLineNumber());
  }

  /** Nothing on the stack carries a line: the first application frame is still the answer. */
  @Test
  void aWalkThatFindsNoLineStillNamesTheFirstApplicationFrame() {
    StackTraceElement[] none = {
        new StackTraceElement("com.example.openiast.demo.OrderDao", "findById", null, -1),
        new StackTraceElement("com.example.openiast.demo.VulnerableServlet", "service", null, -1),
    };

    StackTraceElement caller = BaseFindingListener.callerFrame(none);

    assertEquals("findById", caller.getMethodName(), "a finding is better than a null call site");
    assertEquals(-1, caller.getLineNumber());
  }

  /** The carried invocation call site is used without the listener walking the stack at all. */
  @Test
  void theCarriedCallSiteDoesNotTriggerTheListenerFallbackWalk() {
    long before = CallSiteTracker.fallbackWalks();
    oneFinding("sql-injection", "sql", "z");
    assertEquals(before, CallSiteTracker.fallbackWalks(),
        "a sink whose definition opted into call-site tracking must not cost a second walk");
  }

  /**
   * What a fresh sink hook cost before the fix: {@code new Throwable().getStackTrace()} reads the
   * whole stack on every emit, so a 400-frame request pays 400 frames whether or not the sink
   * reports. The fix reads the base's bounded window, and the fallback answer is unchanged for
   * realistic depth.
   */
  @Test
  void theFallbackCaptureIsBoundedEvenOnADeepStack() {
    StackTraceElement[] frames = captureAtDepth(400);
    assertTrue(
        frames.length <= BaseFindingListener.CALLER_CAPTURE_BUDGET,
        "the fallback scan read " + frames.length + " frames; a reporting path must not read the whole stack");
  }

  /**
   * The bounded capture's frame 0 is the base's own capture entry point, not an application
   * frame. Measured on the demo once the capture became bounded: every finding's className read
   * {@code ThreadStacks.capture}, line 208. The frames here are real (frame 0 is what
   * {@code fallbackFrames()} actually returns); the application frame below it is the stand-in
   * for a caller, which this package cannot supply because every class here is engine code.
   */
  @Test
  void aFallbackWalkSkipsTheBoundedCapturesOwnEntryFrame() {
    StackTraceElement[] real = captureAtDepth(3);
    assertEquals(
        ThreadStacks.class.getName(),
        real[0].getClassName(),
        "frame 0 of a bounded capture is the base's capture entry point");
    StackTraceElement[] frames = {
      real[0],
      new StackTraceElement("com.example.demo.UserServlet", "service", null, 77),
    };

    StackTraceElement caller = BaseFindingListener.callerFrame(frames);

    assertEquals(
        "com.example.demo.UserServlet",
        caller.getClassName(),
        "the capture's entry frame is infrastructure; the application frame below it is the caller");
    assertEquals(77, caller.getLineNumber());
  }

  private static StackTraceElement[] captureAtDepth(int remaining) {
    if (remaining == 0) {
      return BaseFindingListener.fallbackFrames();
    }
    return captureAtDepth(remaining - 1);
  }

  /** A stand-in application class; the name and method are what the finding must echo. */
  static final class Application {
    @SuppressWarnings("unused")
    void handle(String value) {}
  }
}
