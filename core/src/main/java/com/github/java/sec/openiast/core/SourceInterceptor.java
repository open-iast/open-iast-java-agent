package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * The interceptor a source rule becomes: tags the values a framework method introduces as attacker
 * data.
 *
 * <p>The base's servlet plugin already captures the request envelope (parameters, headers, cookies,
 * URI/path/query). What it does not see is a request body a framework decoded itself — a
 * {@code @RequestBody} argument, a JSON binder's return value, a decoder. A source rule names that
 * method, and this interceptor tags the result so the base's propagation advice carries it to a
 * sink.
 *
 * <p>Two label shapes come from {@link Rule}:
 * <ul>
 *   <li>{@code ARGUMENT} — every String argument (or container of Strings) is tagged;
 *   <li>{@code RETURN} — the method's return value is tagged after it runs.
 * </ul>
 * A {@code fromArgument} propagator tags the return value with the sources already on its
 * arguments rather than with a new label; that uses {@code Taint.propagate}.
 */
final class SourceInterceptor implements Interceptor {

  private final Rule rule;
  private final String label;
  private final List<TaintPosition> positions;

  SourceInterceptor(Rule rule) {
    this.rule = rule;
    this.label = labelOf(rule);
    this.positions = rule.getPositions();
  }

  @Override
  public void before(MethodInvocation inv) {
    try {
      if (positions.isEmpty() && rule.isFromArgument()) {
        // Legacy shape: no explicit positions, fromArgument means "every argument".
        Object[] arguments = inv.getArguments();
        if (arguments != null) {
          for (Object argument : arguments) {
            tagValue(argument);
          }
        }
        return;
      }
      for (TaintPosition position : positions) {
        if (position.isReturn()) {
          continue; // the return value does not exist before the call
        }
        tagValue(valueAt(inv, position));
      }
    } catch (Throwable ignored) {
      // Source tagging must never fail the call it observes.
    }
  }

  @Override
  public void after(MethodInvocation inv) {
    try {
      Object result = inv.getReturnValue();
      // Propagator: carry every source already on the positional arguments onto the result.
      if (rule.isFromArgument()) {
        Object[] arguments = inv.getArguments();
        if (arguments != null && result != null) {
          for (Object argument : arguments) {
            if (Taint.isTainted(argument)) {
              Taint.propagate(argument, result);
            }
          }
        }
      }
      for (TaintPosition position : positions) {
        if (position.isReturn()) {
          tagValue(result);
        }
      }
    } catch (Throwable ignored) {
      // See before().
    }
  }

  private static Object valueAt(MethodInvocation inv, TaintPosition position) {
    if (position.isObject()) {
      return inv.getTarget();
    }
    if (!position.isParameter()) {
      return null;
    }
    Object[] arguments = inv.getArguments();
    int index = position.getParameterIndex();
    if (arguments == null || index < 0 || index >= arguments.length) {
      return null;
    }
    return arguments[index];
  }

  /** Tags a String, or every String inside an array / Iterable / Map value, up to a depth. */
  private void tagValue(Object value) {
    if (value == null) {
      return;
    }
    if (value instanceof String || value instanceof CharSequence) {
      Taint.tag(value, label);
      StoreEngine e = StoreEngine.current();
      if (e != null) {
        e.onSource(value, label);
      }
      return;
    }
    tagContainer(value, 0);
  }

  private void tagContainer(Object value, int depth) {
    if (value == null || depth > 8) {
      return;
    }
    if (value instanceof String || value instanceof CharSequence) {
      Taint.tag(value, label);
      return;
    }
    if (value instanceof Object[]) {
      for (Object element : (Object[]) value) {
        tagContainer(element, depth + 1);
      }
      return;
    }
    if (value instanceof Iterable) {
      for (Object element : (Iterable<?>) value) {
        tagContainer(element, depth + 1);
      }
      return;
    }
    if (value instanceof java.util.Map) {
      for (Object element : ((java.util.Map<?, ?>) value).values()) {
        tagContainer(element, depth + 1);
      }
    }
  }

  static String labelOf(Rule rule) {
    String label = rule.getSourceLabel();
    if (label != null && !label.isEmpty()) {
      return label;
    }
    return "source:" + rule.getId();
  }

  String label() {
    return label;
  }
}
