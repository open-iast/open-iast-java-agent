package com.github.java.sec.openiast.core;

import com.github.cc11001100.weavergirl.api.probe.CallSiteSensor;
import com.github.cc11001100.weavergirl.api.probe.SinkSensor;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RuleSet;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.ArrayList;
import java.util.List;

/**
 * Turns the rule pack's sink rules into the base's <em>sensor</em> declarations.
 *
 * <p>Two shapes, both registered through {@code PluginContext} rather than a product-owned
 * {@code ClassFileTransformer} (the base's registry is the supported path: it governs retransform
 * safety, class filters, late-loaded subclasses and lifecycle for us):
 *
 * <ul>
 *   <li>{@link #sinkSensors(RuleSet)} — a {@code sensor: true} sink names a method whose own body
 *       is dangerous, so the base weaves one {@code Taint.sink} call into it before the body runs
 *       (the check must see the value before the writer flushes or the URL connects).
 *   <li>{@link #callSiteSensors(RuleSet)} — a {@code callSite: true} sink names a <em>callee</em>
 *       the product cannot weave ({@code Runtime.exec}, {@code URL.openConnection}, a library's
 *       connect). The base weaves the check into the callers instead, which is the only way to see
 *       that argument without touching the callee's class.
 * </ul>
 *
 * <p>A {@code block: true} sink is declared with {@code rejectOnHit} / {@code blockOnHit}: a hit
 * refuses the call after reporting it, with the failure shape governed by the engine-wide
 * {@code Taint.setBlockThrows} setting.
 *
 * <p>Only parameter positions can be checked on a sensor: a receiver or a return value does not
 * exist before the body runs. A rule that names none is treated as "the first argument", which is
 * the shape most framework writers take.
 */
final class SinkSensors {

  private SinkSensors() {}

  /** The {@code sensor: true} rules as base sink sensors; empty when none opted in. */
  static List<SinkSensor> sinkSensors(final RuleSet rules) {
    List<SinkSensor> out = new ArrayList<SinkSensor>();
    for (final Rule rule : rules.all()) {
      if (rule.getKind() != RuleKind.SINK
          || !rule.isEnabled()
          || !rule.isSensor()
          || rule.getMatcher().getClassName() == null
          || rule.getMatcher().getMethodName() == null) {
        continue;
      }
      out.add(
          new SinkSensor() {
            @Override
            public boolean wants(String className) {
              return rule.getMatcher().matchesClass(className);
            }

            @Override
            public List<SinkSite> sites() {
              return sitesOf(rule, /*callSite*/ false);
            }
          });
    }
    return out;
  }

  /** The {@code callSite: true} rules as base call-site sensors; empty when none opted in. */
  static List<CallSiteSensor> callSiteSensors(final RuleSet rules) {
    List<CallSiteSensor> out = new ArrayList<CallSiteSensor>();
    for (final Rule rule : rules.all()) {
      if (rule.getKind() != RuleKind.SINK
          || !rule.isEnabled()
          || !rule.isCallSite()
          || rule.getMatcher().getClassName() == null
          || rule.getMatcher().getMethodName() == null) {
        continue;
      }
      out.add(
          new CallSiteSensor() {
            @Override
            public List<CallSite> sites() {
              List<SinkSensor.SinkSite> sinkSites = sitesOf(rule, /*callSite*/ true);
              List<CallSite> callSites = new ArrayList<CallSite>();
              for (SinkSensor.SinkSite site : sinkSites) {
                // A SinkSite is per class; the call-site form is per callee, which is the same two
                // names plus the argument subset. Reuse the position parsing rather than repeat it.
                List<Integer> arguments = new ArrayList<Integer>();
                boolean returnValue = false;
                boolean receiver = false;
                boolean reject = false;
                for (SinkSensor.SinkSite.Target target : site.targets()) {
                  if (target.isReturnValue()) {
                    returnValue = true;
                  } else if (target.isReceiver()) {
                    receiver = true;
                  } else {
                    arguments.add(target.argumentIndex());
                  }
                  reject |= target.rejectsOnHit();
                }
                if (receiver) {
                  // A receiver check is not expressible at a call site: the callee's own object is
                  // exactly what the base never rewrites. Drop only the receiver target and keep
                  // every parameter the rule names, rather than the whole site.
                  receiver = false;
                }
                int[] indexes = new int[arguments.size()];
                for (int i = 0; i < indexes.length; i++) {
                  indexes[i] = arguments.get(i);
                }
                callSites.add(
                    new CallSite(
                        rule.getMatcher().getClassName(),
                        rule.getMatcher().getMethodName(),
                        /*calleeDescriptor*/ null,
                        sinkKindOf(rule),
                        indexes,
                        returnValue,
                        reject));
              }
              return callSites;
            }
          });
    }
    return out;
  }

  /** The base sink site a rule names; {@code callSite} only changes how positions are read. */
  private static List<SinkSensor.SinkSite> sitesOf(Rule rule, boolean callSite) {
    List<SinkSensor.SinkSite.Target> targets = new ArrayList<SinkSensor.SinkSite.Target>();
    List<TaintPosition> positions = rule.getPositions();
    if (positions.isEmpty()) {
      targets.add(target(TaintPosition.parameter(0), rule.isBlock()));
    } else {
      for (TaintPosition position : positions) {
        targets.add(target(position, rule.isBlock()));
      }
    }
    SinkSensor.SinkSite site =
        new SinkSensor.SinkSite(
            rule.getMatcher().getClassName(),
            rule.getMatcher().getMethodName(),
            sinkKindOf(rule),
            targets);
    List<SinkSensor.SinkSite> one = new ArrayList<SinkSensor.SinkSite>(1);
    one.add(site);
    return one;
  }

  /**
   * The base target for one position. A parameter is an entry check; {@code R} is a before-return
   * check; {@code O} is the receiver. A non-parameter target on a call-site rule is filtered by the
   * caller ({@link #callSiteSensors}).
   */
  private static SinkSensor.SinkSite.Target target(TaintPosition position, boolean block) {
    SinkSensor.SinkSite.Target base;
    if (position.isReturn()) {
      base = SinkSensor.SinkSite.Target.returnValue();
    } else if (position.isObject()) {
      base = SinkSensor.SinkSite.Target.receiver();
    } else {
      base = SinkSensor.SinkSite.Target.argument(position.getParameterIndex());
    }
    return block ? base.rejectingOnHit() : base;
  }

  private static String sinkKindOf(Rule rule) {
    String kind = rule.getSinkKind();
    return kind == null || kind.isEmpty() ? rule.getId() : kind;
  }
}
