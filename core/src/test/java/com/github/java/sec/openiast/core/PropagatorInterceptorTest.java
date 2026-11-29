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
  void aFieldWrittenBeforeAnExceptionStillCarriesTaint() {
    // A method fills a field and then throws; the data still flowed, so the field is tainted even
    // though after() never ran.
    Rule rule =
        Rule.builder()
            .id("fill-then-fail")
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
    inv.setThrowable(new RuntimeException("boom"));
    propagator.onException(inv);
    assertTrue(Taint.isTainted(entity.displayName), "a field written before the throw is tainted");
  }

  @Test
  void aTargetBeanGetsTaintOnItsStringFieldsNotJustTheObject() {
    // A mapper returns a DTO whose field carries the request value; a downstream sink reads that
    // field, so the taint must land on the field value, not only on the DTO object identity.
    Rule rule =
        Rule.builder()
            .id("to-dto")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.Map").methodName("toDto").build())
            .positions(TaintPosition.parameter(0))
            .targets(TaintPosition.returnValue())
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);
    String raw = new String("evil");
    Taint.tag(raw, "http.parameter:q");
    Dto out = new Dto();
    out.name = new String("placeholder");
    MethodInvocation inv = new MethodInvocation(Object.class, "toDto", null, new Object[] {raw});
    inv.setReturnValue(out);
    propagator.after(inv);
    assertTrue(Taint.isTainted(out.name), "the target DTO's field carries the taint");
  }

  @Test
  void aSourceObjectWhoseFieldsAreTaintedStillPropagates() {
    // A DTO whose String field is tainted but the DTO object itself is not marked — the shape of a
    // JSON body deserialized into a bean. The propagator must see the tainted field.
    Rule rule =
        Rule.builder()
            .id("dto-flow")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.Svc").methodName("use").build())
            .positions(TaintPosition.parameter(0))
            .targets(TaintPosition.returnValue())
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);
    Dto dto = new Dto();
    dto.name = new String("evil");
    Taint.tag(dto.name, "http.body.json:name");
    String output = new String("out");
    MethodInvocation inv = new MethodInvocation(Object.class, "use", null, new Object[] {dto});
    inv.setReturnValue(output);
    propagator.after(inv);
    assertTrue(Taint.isTainted(output), "the tainted field of the source DTO flows into the result");
  }

  /** A bean with a tainted String field, the object itself unmarked. */
  static final class Dto {
    String name;
  }

  @Test
  void aContainerSourceWhoseElementsAreTaintedStillPropagates() {
    // A request array whose elements are tainted but the array object itself is not marked — the
    // common shape of getParameterValues(). The propagator must flatten to the tainted elements.
    Rule rule =
        Rule.builder()
            .id("arr-map")
            .kind(RuleKind.PROPAGATOR)
            .matcher(RuleMatcher.builder().className("a.M").methodName("m").build())
            .positions(TaintPosition.parameter(0))
            .targets(TaintPosition.returnValue())
            .build();
    PropagatorInterceptor propagator = new PropagatorInterceptor(rule);
    String e1 = new String("evil1");
    String e2 = new String("evil2");
    Taint.tag(e1, "http.parameter:a");
    Taint.tag(e2, "http.parameter:b");
    String[] array = new String[] {e1, e2};   // the array itself is not tagged
    String output = new String("out");
    MethodInvocation inv = new MethodInvocation(Object.class, "m", null, new Object[] {array});
    inv.setReturnValue(output);
    propagator.after(inv);
    assertTrue(Taint.isTainted(output), "the tainted elements flow into the result");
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
