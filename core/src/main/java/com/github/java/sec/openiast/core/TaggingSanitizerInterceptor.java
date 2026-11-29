package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.TaintTag;

/**
 * The interceptor a sanitiser rule becomes. Where the base's {@code TaintSanitizerInterceptor}
 * simply clears the source mark, this one stamps the encoding the sanitiser proves — an HTML
 * encoder stamps {@link TaintTag#HTML_ENCODED}, a numeric cast stamps
 * {@link TaintTag#NUMERIC_LIMITED_CHARS}. The sink's tag check then exempts the value for the
 * sinks that encoding neutralises, without clearing taint that still matters to other sinks.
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
    if (tag != null) {
      TaintTagStore.stamp(value, tag);
      // The value is still tainted (other sinks care), but stamped safe for this sink.
    } else {
      Taint.untaint(value);
    }
  }
}
