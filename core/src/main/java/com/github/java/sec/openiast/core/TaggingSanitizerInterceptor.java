package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.TaintTag;
import com.github.java.sec.openiast.common.VulnTagTable;
import java.util.List;

/**
 * The interceptor a sanitiser rule becomes. Where the base's {@code TaintSanitizerInterceptor}
 * simply clears the source mark, this one stamps the encoding the sanitiser proves — an HTML
 * encoder stamps {@link TaintTag#HTML_ENCODED}, a numeric cast stamps
 * {@link TaintTag#NUMERIC_LIMITED_CHARS}. The sink's tag check then exempts the value for the
 * sinks that encoding neutralises, without clearing taint that still matters to other sinks.
 *
 * <p>Two exemptions are recorded for every value the sanitiser proves safe:
 *
 * <ul>
 *   <li><b>Product tag check</b> ({@link TaintTagStore}) — the per-value tag set a product sink
 *       consults before it reports.
 *   <li><b>Base sink exemption</b> ({@code Taint.exemptFromSink}) — the same fact told to the
 *       engine itself, so a <em>base</em> sink (JDBC SQL, process execution) skips the pair for the
 *       volcano kind whose disallowed tags match this encoding. That way a value that was SQL-
 *       encoded does not fire the base's {@code sql} sink in the JDBC plugin either, even though
 *       that finding never runs a product tag check.
 * </ul>
 *
 * <p>A rule with no tag (a plain {@code untaint} sanitiser) falls back to clearing the source on the
 * return value, which is the base's behaviour.
 */
final class TaggingSanitizerInterceptor implements Interceptor {

  private final TaintTag tag;

  TaggingSanitizerInterceptor(TaintTag tag) {
    this.tag = tag;
  }

  @Override
  public void after(MethodInvocation inv) {
    try {
      Object result = inv.getReturnValue();
      if (result == null) {
        // A sanitiser that cleans its argument in place has no return value; clean the first
        // String argument, as the base's argument() mode does.
        Object[] arguments = inv.getArguments();
        if (arguments != null && arguments.length > 0 && arguments[0] != null) {
          apply(arguments[0]);
        }
        return;
      }
      apply(result);
    } catch (Throwable ignored) {
      // A sanitiser hook must not fail the call it observes.
    }
  }

  private void apply(Object value) {
    if (tag == null) {
      Taint.untaint(value);
      return;
    }
    TaintTagStore.stamp(value, tag);
    // The value is still tainted (other sinks care), but stamped safe for the sinks this encoding
    // neutralises. Tell the engine the same fact so its own sinks honour it too.
    exemptFromBaseSinks(value, tag);
  }

  /**
   * Records, for every vuln kind whose disallowed tag set contains this encoding, that the value's
   * flow is safe for that sink family. A sink that has no tag rule is left alone: only the
   * product's own tag check can judge it, and the base has no opinion to record.
   */
  private static void exemptFromBaseSinks(Object value, TaintTag tag) {
    if (tag == null) {
      return;
    }
    List<String> sources;
    try {
      sources = Taint.sources(value);
    } catch (Throwable unavailable) {
      return;
    }
    if (sources == null || sources.isEmpty()) {
      return;
    }
    VulnTagTable table = VulnTagTableHolder.get();
    if (table == null) {
      return;
    }
    for (String sinkKind : table.all().keySet()) {
      VulnTagTable.TagCheck check = table.get(sinkKind);
      if (check == null || !check.disallowed().contains(tag)) {
        continue;
      }
      for (String source : sources) {
        Taint.exemptFromSink(value, source, sinkKind);
      }
    }
  }
}
