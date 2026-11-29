package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RuleMatcher;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The method-level propagation layer: a propagator rule carries taint from a source slot to a
 * target slot, on top of the base's JDK-string engine.
 */
class PropagatorInterceptorTest {

  @BeforeEach
  void open() {
    Taint.openScope();
  }

  @AfterEach
  void close() {
    Taint.closeScope();
    TaintTagStore.clearThread();
  }

  @Test
  void aMapperCarriesArgumentTaintOntoTheReturnValue() {
    Rule rule =
        Rule.builder()
            .id("dto-map")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.Mapper").methodName("map").build())
            .positions(TaintPosition.parameter(0))
            .targets(TaintPosition.returnValue())
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);

    String input = new String("attacker");
    Taint.tag(input, "http.parameter:q");
    String output = new String("mapped");
    MethodInvocation inv = new MethodInvocation(Object.class, "map", null, new Object[] {input});
    inv.setReturnValue(output);
    propagator.after(inv);

    assertTrue(Taint.isTainted(output), "the mapped value inherits the source's taint");
    assertTrue(Taint.hasSource(output, "http.parameter:q"));
  }

  @Test
  void aPutPropagatesIntoTheContainerTarget() {
    Rule rule =
        Rule.builder()
            .id("map-put")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.Store").methodName("put").build())
            .positions(TaintPosition.parameter(1))     // the value
            .targets(TaintPosition.parameter(0))        // the map
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);

    String value = new String("evil");
    Taint.tag(value, "http.parameter:q");
    Map<String, Object> map = new HashMap<String, Object>();
    map.put("k", new String("stored"));
    MethodInvocation inv =
        new MethodInvocation(Object.class, "put", null, new Object[] {map, value});
    propagator.after(inv);

    assertTrue(Taint.isTainted(map.get("k")), "the stored value inherits the source's taint");
  }

  @Test
  void aPropagatorWithNoSourceCopiesEveryTaintedArgument() {
    Rule rule =
        Rule.builder()
            .id("copy")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.Copy").methodName("copy").build())
            .targets(TaintPosition.returnValue())
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);
    String tainted = new String("evil");
    Taint.tag(tainted, "http.parameter:q");
    String result = new String("copy");
    MethodInvocation inv = new MethodInvocation(Object.class, "copy", null, new Object[] {"clean", tainted});
    inv.setReturnValue(result);
    propagator.after(inv);
    assertTrue(Taint.isTainted(result));
  }

  @Test
  void aFieldTargetCarriesTaintOntoTheNamedField() throws Exception {
    Rule rule =
        Rule.builder()
            .id("dto-copy")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.Entity").methodName("fill").build())
            .positions(TaintPosition.parameter(0))
            .targets(TaintPosition.field("displayName"))
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);

    String raw = new String("evil");
    Taint.tag(raw, "http.parameter:q");
    Entity entity = new Entity();
    entity.displayName = new String("placeholder");
    MethodInvocation inv = new MethodInvocation(Entity.class, "fill", entity, new Object[] {raw});
    propagator.after(inv);

    assertTrue(Taint.isTainted(entity.displayName), "the named field inherits the source's taint");
  }

  /** A DTO/entity whose sensitive value lands in a private field. */
  static final class Entity {
    String displayName;
  }
}
