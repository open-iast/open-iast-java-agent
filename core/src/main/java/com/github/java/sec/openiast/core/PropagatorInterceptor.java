package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;

/**
 * The interceptor a {@code PROPAGATOR} rule becomes: it carries taint from the rule's source slots
 * to its target slots. This is the product's method-level propagation layer, sitting on top of the
 * base's JDK-string engine — the base propagates {@code concat}/{@code substring}/{@code append}
 * inside the JDK, but it does not know that {@code userMapper.map(dto)} returns attacker data, or
 * that {@code map.put(k, v)} stores it. A propagator rule does.
 *
 * <p>Sources are read <em>before</em> the call (the arguments and the receiver); targets are written
 * <em>after</em> it. A target is:
 * <ul>
 *   <li>{@code R} — the return value;
 *   <li>{@code O} — the receiver, copied wholesale (an entity the method filled in);
 *   <li>{@code Pn} — a container argument ({@link java.util.Map}/{@link java.util.Collection}/{@code array}):
 *       every element the source implies is copied into it.
 * </ul>
 * A source slot carries its own taint: if source is {@code P0} and target is {@code R}, the return
 * value inherits P0's sources; if the source is a container, its tainted elements are copied into
 * the target container.
 */
final class PropagatorInterceptor implements Interceptor {

  private final Rule rule;
  private final List<TaintPosition> sources;
  private final List<TaintPosition> targets;

  PropagatorInterceptor(Rule rule) {
    this.rule = rule;
    this.sources = rule.getPositions();
    this.targets = rule.getTargets();
  }

  @Override
  public void after(MethodInvocation inv) {
    try {
      propagate(inv);
    } catch (Throwable ignored) {
      // A propagator must never fail the call it observes.
    }
  }

  private void propagate(MethodInvocation inv) {
    // Gather the tainted source values once.
    java.util.List<Object> sourceValues = new java.util.ArrayList<Object>();
    if (sources.isEmpty()) {
      // A propagator with no sources copies every tainted argument.
      Object[] arguments = inv.getArguments();
      if (arguments != null) {
        for (Object argument : arguments) {
          if (Taint.isTainted(argument)) {
            sourceValues.add(argument);
          }
        }
      }
    } else {
      for (TaintPosition source : sources) {
        Object value = valueAt(inv, source, /*fallback*/ null);
        if (value != null && Taint.isTainted(value)) {
          sourceValues.add(value);
        }
      }
    }
    if (sourceValues.isEmpty()) {
      return;
    }
    for (TaintPosition target : targets) {
      writeTarget(inv, target, sourceValues);
    }
  }

  private void writeTarget(MethodInvocation inv, TaintPosition target, java.util.List<Object> sources) {
    if (target.isReturn()) {
      Object result = inv.getReturnValue();
      copyInto(result, sources);
      return;
    }
    if (target.isObject()) {
      Object receiver = inv.getTarget();
      copyInto(receiver, sources);
      return;
    }
    if (target.isField()) {
      // F:name — copy the taint onto the value the named field currently holds, on the receiver.
      Object holder = inv.getTarget();
      Object fieldValue = readField(holder, target.getFieldName());
      copyInto(fieldValue, sources);
      return;
    }
    if (target.isParameter()) {
      Object container = argumentAt(inv, target.getParameterIndex());
      copyInto(container, sources);
    }
  }

  /** Reads a field's current value reflectively; null on any failure. */
  private static Object readField(Object holder, String fieldName) {
    if (holder == null || fieldName == null) {
      return null;
    }
    Class<?> type = holder.getClass();
    while (type != null) {
      try {
        java.lang.reflect.Field field = type.getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.get(holder);
      } catch (NoSuchFieldException next) {
        type = type.getSuperclass();
      } catch (Throwable failure) {
        return null;
      }
    }
    return null;
  }

  /** Copy every source's taint onto {@code target}, element-wise for a container. */
  private void copyInto(Object target, java.util.List<Object> sources) {
    if (target == null) {
      return;
    }
    for (Object source : sources) {
      if (source == target) {
        continue; // in-place: s already carries its own taint
      }
      if (isContainer(target)) {
        copyIntoContainer(target, source);
      } else {
        Taint.propagate(source, target);
      }
    }
  }

  /** For a target container, copy the source's taint onto its values/elements. */
  private void copyIntoContainer(Object target, Object source) {
    if (target instanceof java.util.Map) {
      java.util.Map<?, ?> map = (java.util.Map<?, ?>) target;
      for (Object value : map.values()) {
        if (value != null) {
          Taint.propagate(source, value);
        }
      }
      return;
    }
    if (target instanceof java.util.Collection) {
      for (Object element : (java.util.Collection<?>) target) {
        if (element != null) {
          Taint.propagate(source, element);
        }
      }
      return;
    }
    if (target instanceof Object[]) {
      for (Object element : (Object[]) target) {
        if (element != null) {
          Taint.propagate(source, element);
        }
      }
    }
  }

  private static boolean isContainer(Object value) {
    return value instanceof java.util.Map
        || value instanceof java.util.Collection
        || value instanceof Object[];
  }

  private static Object valueAt(MethodInvocation inv, TaintPosition position, Object fallback) {
    if (position.isObject()) {
      return inv.getTarget() == null ? fallback : inv.getTarget();
    }
    if (position.isField()) {
      return readField(inv.getTarget(), position.getFieldName());
    }
    if (position.isReturn()) {
      return inv.getReturnValue();
    }
    if (position.isParameter()) {
      return argumentAt(inv, position.getParameterIndex());
    }
    return fallback;
  }

  private static Object argumentAt(MethodInvocation inv, int index) {
    Object[] arguments = inv.getArguments();
    if (arguments == null || index < 0 || index >= arguments.length) {
      return null;
    }
    return arguments[index];
  }
}
