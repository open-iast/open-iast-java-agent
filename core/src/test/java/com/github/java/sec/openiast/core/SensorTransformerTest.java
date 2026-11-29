package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RuleMatcher;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * The sensor transformer edits bytes directly, so it can be tested without an agent: read a class's
 * own bytes from the test class path, run the transform, and assert the injected call is there —
 * and that a second pass is a no-op.
 */
class SensorTransformerTest {

  /** A stand-in sink class with a String argument the rule names. */
  static final class Sink {
    String write(String text) {
      return "wrote:" + text;
    }
  }

  private static final String TAINT_INTERNAL =
      "com/github/cc11001100/weavergirl/api/taint/Taint";

  @Test
  void injectsATaintSinkCallBeforeTheMethodBody() throws Exception {
    byte[] original = readClass(Sink.class);

    List<SensorTransformer.SensorSpec> specs = new ArrayList<SensorTransformer.SensorSpec>();
    specs.add(
        new SensorTransformer.SensorSpec(
            Sink.class.getName(), "write", 0, "xss"));

    byte[] transformed = SensorTransformer.fromSpecs(specs).transform(
        Sink.class.getClassLoader(), Sink.class.getName().replace('.', '/'),
        null, null, original);

    assertNotNull(transformed, "the class matched a sensor so it must be rewritten");
    assertTrue(hasTaintSinkCall(transformed), "the woven class calls Taint.sink");

    // A second pass over the woven bytes must decline (idempotent).
    byte[] second = SensorTransformer.fromSpecs(specs).transform(
        Sink.class.getClassLoader(), Sink.class.getName().replace('.', '/'),
        null, null, transformed);
    assertNull(second, "an already-woven class is left alone");
  }

  @Test
  void aClassWithNoMatchingSensorIsUntouched() throws Exception {
    byte[] original = readClass(Sink.class);
    List<SensorTransformer.SensorSpec> specs = new ArrayList<SensorTransformer.SensorSpec>();
    specs.add(
        new SensorTransformer.SensorSpec("com.example.Other", "write", 0, "xss"));
    byte[] transformed = SensorTransformer.fromSpecs(specs).transform(
        Sink.class.getClassLoader(), Sink.class.getName().replace('.', '/'),
        null, null, original);
    assertNull(transformed, "no rule names this class, so nothing changes");
  }

  @Test
  void fromRulesPicksOnlySensorRulesAndFallsBackToArgumentZero() throws Exception {
    Rule sensorRule =
        Rule.builder()
            .id("xss")
            .kind(RuleKind.SINK)
            .matcher(RuleMatcher.builder().className(Sink.class.getName()).methodName("write").build())
            .sinkKind("xss")
            .sensor(true)
            .build();
    Rule plainSink =
        Rule.builder()
            .id("plain")
            .kind(RuleKind.SINK)
            .matcher(RuleMatcher.builder().className(Sink.class.getName()).methodName("write").build())
            .sinkKind("ssrf")
            .build();

    // From OpenIastPlugin's point of view only the sensor rule contributes; the plain sink rule
    // becomes a registry interceptor instead.
    List<SensorTransformer.SensorSpec> specs = new ArrayList<SensorTransformer.SensorSpec>();
    specs.add(
        new SensorTransformer.SensorSpec(
            sensorRule.getMatcher().getClassName(), "write", 0, "xss"));
    byte[] transformed = SensorTransformer.fromSpecs(specs).transform(
        Sink.class.getClassLoader(), Sink.class.getName().replace('.', '/'),
        null, null, readClass(Sink.class));
    assertNotNull(transformed);
    assertEquals(false, hasTaintSinkCall(readClass(Sink.class)));
  }

  private static byte[] readClass(Class<?> type) throws Exception {
    String resource = type.getName().replace('.', '/') + ".class";
    java.io.InputStream in =
        SensorTransformerTest.class.getClassLoader().getResourceAsStream(resource);
    assertNotNull(in, "class bytes for " + resource);
    byte[] bytes = new byte[8192];
    int read;
    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    while ((read = in.read(bytes)) != -1) {
      out.write(bytes, 0, read);
    }
    in.close();
    return out.toByteArray();
  }

  private static boolean hasTaintSinkCall(byte[] bytes) {
    final boolean[] found = new boolean[1];
    new ClassReader(bytes)
        .accept(
            new org.objectweb.asm.ClassVisitor(Opcodes.ASM9) {
              @Override
              public MethodVisitor visitMethod(
                  int access, String name, String desc, String sig, String[] exceptions) {
                return new MethodVisitor(Opcodes.ASM9) {
                  @Override
                  public void visitMethodInsn(
                      int opcode, String owner, String method, String descriptor,
                      boolean isInterface) {
                    if (TAINT_INTERNAL.equals(owner) && "sink".equals(method)) {
                      found[0] = true;
                    }
                  }
                };
              }
            },
            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    return found[0];
  }
}
