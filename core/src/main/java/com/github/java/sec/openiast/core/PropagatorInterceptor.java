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
      propagate(inv, /*threw*/ false);
    } catch (Throwable ignored) {
      // A propagator must never fail the call it observes.
    }
  }

  @Override
  public void onException(MethodInvocation inv) {
    // A method can write into a field or container and then throw; the data still flowed. Only the
    // return value is unavailable on this path, so skip targets that name it.
    try {
      propagate(inv, /*threw*/ true);
    } catch (Throwable ignored) {
      // See after().
    }
  }

  private void propagate(MethodInvocation inv, boolean threw) {
    // Gather the tainted source values once.
    java.util.List<Object> sourceValues = new java.util.ArrayList<Object>();
    if (sources.isEmpty()) {
      // A propagator with no sources copies every tainted argument.
      Object[] arguments = inv.getArguments();
      if (arguments != null) {
        for (Object argument : arguments) {
          collectTainted(argument, sourceValues, 0);
        }
      }
    } else {
      for (TaintPosition source : sources) {
        collectTainted(valueAt(inv, source, /*fallback*/ null), sourceValues, 0);
      }
    }
    if (sourceValues.isEmpty()) {
      return;
    }
    for (TaintPosition target : targets) {
      writeTarget(inv, target, sourceValues, threw);
    }
  }

  /**
   * Append every tainted value reachable from {@code value}: the value itself, or — when it is a
   * container whose elements are tagged but the container object is not — its tainted leaves.
   * This is the {@code getParameterValues()} shape: a {@code String[]} whose elements came from
   * the request carries no mark on the array object, only on each element.
   */
  private static void collectTainted(Object value, java.util.List<Object> out, int depth) {
    if (value == null) {
      return;
    }
    if (Taint.isTainted(value)) {
      out.add(value);
      return; // a marked container contributes as one value; no need to descend
    }
    if (depth >= 8) {
      return;
    }
    if (value instanceof Object[]) {
      for (Object element : (Object[]) value) {
        collectTainted(element, out, depth + 1);
      }
      return;
    }
    if (value instanceof java.util.Map) {
      for (Object element : ((java.util.Map<?, ?>) value).values()) {
        collectTainted(element, out, depth + 1);
      }
      return;
    }
    if (value instanceof Iterable) {
      for (Object element : (Iterable<?>) value) {
        collectTainted(element, out, depth + 1);
      }
      return;
    }
    if (isScalar(value)) {
      return; // a clean scalar: nothing to descend
    }
    // A bean (a JSON body deserialized into a DTO): its taint lives in String fields, not on the
    // object. Walk the readable fields and collect the tainted leaves.
    collectFromFields(value, out, depth);
  }

  /** Scans a bean's value-typed fields for tainted leaves; skipped for JDK/library types. */
  private static void collectFromFields(Object bean, java.util.List<Object> out, int depth) {
    Class<?> type = bean.getClass();
    String typeName = type.getName();
    if (typeName.startsWith("java.")
        || typeName.startsWith("javax.")
        || typeName.startsWith("jdk.")
        || typeName.startsWith("sun.")
        || typeName.startsWith("com.sun.")) {
      return; // JDK internals: their taint is already on the object via the base's advice
    }
    for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
      for (java.lang.reflect.Field field : current.getDeclaredFields()) {
        if (java.lang.reflect.Modifier.isStatic(field.getModifiers())
            || field.getType().isPrimitive()) {
          continue;
        }
        try {
          field.setAccessible(true);
          collectTainted(field.get(bean), out, depth + 1);
        } catch (Throwable ignored) {
          // a field we cannot read is simply not a source we can see
        }
      }
    }
  }

  private static boolean isScalar(Object value) {
    return value instanceof CharSequence
        || value instanceof Number
        || value instanceof Boolean
        || value instanceof Character
        || value instanceof java.util.Date;
  }

  private void writeTarget(
      MethodInvocation inv, TaintPosition target, java.util.List<Object> sources, boolean threw) {
    if (target.isReturn()) {
      if (threw) {
        return; // the method threw: no return value to write
      }
      Object result = inv.getReturnValue();
      copyInto(result, sources);
      StoreEngine e = StoreEngine.current();
      if (e != null && sources.size() == 1) {
        e.onPropagate(sources.get(0), result);
      }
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
      } else if (isBeanTarget(target)) {
        // The target is a DTO/entity whose field carries the data (a mapper returning a bean):
        // put the taint on that bean's String/container fields, not only on the object identity.
        copyIntoFields(target, source, 0);
        Taint.propagate(source, target); // also mark the object, so a wholesale copy stays visible
      } else {
        Taint.propagate(source, target);
      }
    }
  }

  /** Whether {@code target} is an application bean (not a scalar, not a JDK type). */
  private static boolean isBeanTarget(Object target) {
    if (isScalar(target)) {
      return false;
    }
    String typeName = target.getClass().getName();
    return !(typeName.startsWith("java.")
        || typeName.startsWith("javax.")
        || typeName.startsWith("jdk.")
        || typeName.startsWith("sun.")
        || typeName.startsWith("com.sun."));
  }

  /** Copy the taint onto a bean's value-typed fields (bounded depth and field count). */
  private void copyIntoFields(Object bean, Object source, int depth) {
    if (bean == null || depth >= 8) {
      return;
    }
    int budget = 128; // do not walk a huge object graph on the request thread
    for (Class<?> current = bean.getClass();
        current != null && current != Object.class;
        current = current.getSuperclass()) {
      for (java.lang.reflect.Field field : current.getDeclaredFields()) {
        if (budget-- <= 0) {
          return;
        }
        if (java.lang.reflect.Modifier.isStatic(field.getModifiers())
            || field.getType().isPrimitive()) {
          continue;
        }
        try {
          field.setAccessible(true);
          Object fieldValue = field.get(bean);
          if (fieldValue == null) {
            continue;
          }
          // Recurse only on containers (bounded by depth); for a nested bean stop here — its own
          // fields are copied by a fresh copyIntoFields call only when it is reached as a target,
          // which keeps this from looping around a cyclic object graph.
          if (isContainer(fieldValue)) {
            copyIntoContainer(fieldValue, source);
          } else if (!isBeanTarget(fieldValue)) {
            Taint.propagate(source, fieldValue);
          }
        } catch (Throwable ignored) {
          // a field we cannot write is simply not a destination we can use
        }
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
