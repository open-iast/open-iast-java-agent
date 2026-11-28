package com.github.java.sec.openiast.core;

import java.util.ArrayList;
import java.util.List;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Weaves the product's framework-level sinks: a call to a configured method gets a
 * {@code Taint.sink(sinkKind, value)} call on the argument a rule names, before the method body
 * runs. This is the one place the product touches bytecode, through the base's supported escape
 * hatch — {@code PluginContext.registerTransformer}, governed by the base's
 * {@code InstrumentationHandle}. There is no product-owned engine: no {@code AgentBuilder}, no
 * advice inlining, no shaded ByteBuddy. ASM edits the class the base already handed us.
 *
 * <p>The woven call targets <strong>only</strong> the base's public {@code Taint} class, never a
 * product class. Application classes are not loaded by the plugin's class loader (that loader is
 * child-first and does not contain application or plugin-internal classes), so a woven call into
 * anything else would fail with {@code NoClassDefFoundError} the first time the method runs.
 * {@code Taint} is reachable from the application loader through parent delegation, and it is what
 * the base's own JDK advice calls at run time.
 *
 * <p>The injected code is branchless — {@code Taint.sink} does its own taint check and emits only
 * for a tainted value — so the original stack map frames stay valid and a retransform keeps the
 * class's shape. It is idempotent (a re-run sees the {@code Taint.sink} call and returns
 * {@code null}) and conservative (it rewrites only the exact class and method a rule names) and
 * never throws.
 */
final class SensorTransformer implements java.lang.instrument.ClassFileTransformer {

  private static final String TAINT_INTERNAL =
      "com/github/cc11001100/weavergirl/api/taint/Taint";
  /** {@code public static boolean sink(String sinkKind, Object... values)}. */
  private static final String TAINT_SINK_DESC = "(Ljava/lang/String;[Ljava/lang/Object;)Z";
  private static final String OBJECT_ARRAY = "[Ljava/lang/Object;";

  /** One wired point: where to check, which argument, and which sink. */
  static final class Sensor {
    final String methodName;
    final int argumentIndex; // 0-based parameter position
    final String sinkKind;

    Sensor(String methodName, int argumentIndex, String sinkKind) {
      this.methodName = methodName;
      this.argumentIndex = argumentIndex;
      this.sinkKind = sinkKind;
    }
  }

  /** One descriptor built from a rule; the transformer turns it into a {@link Sensor}. */
  static final class SensorSpec {
    final String className; // dotted name
    final String methodName;
    final int argumentIndex;
    final String sinkKind;

    SensorSpec(String className, String methodName, int argumentIndex, String sinkKind) {
      this.className = className;
      this.methodName = methodName;
      this.argumentIndex = argumentIndex;
      this.sinkKind = sinkKind;
    }
  }

  private final java.util.Map<String, List<Sensor>> sensorsByClass;

  private SensorTransformer(java.util.Map<String, List<Sensor>> sensorsByClass) {
    this.sensorsByClass = java.util.Collections.unmodifiableMap(sensorsByClass);
  }

  static SensorTransformer fromSpecs(List<SensorSpec> specs) {
    java.util.Map<String, List<Sensor>> byClass =
        new java.util.LinkedHashMap<String, List<Sensor>>();
    for (SensorSpec spec : specs) {
      List<Sensor> list = byClass.get(spec.className);
      if (list == null) {
        list = new ArrayList<Sensor>();
        byClass.put(spec.className, list);
      }
      list.add(new Sensor(spec.methodName, spec.argumentIndex, spec.sinkKind));
    }
    return new SensorTransformer(byClass);
  }

  @Override
  public byte[] transform(
      ClassLoader loader,
      String className,
      Class<?> classBeingRedefined,
      java.security.ProtectionDomain protectionDomain,
      byte[] classfileBuffer) {
    if (className == null || classfileBuffer == null) {
      return null;
    }
    List<Sensor> sensors = sensorsByClass.get(className.replace('/', '.'));
    if (sensors == null || sensors.isEmpty()) {
      return null;
    }
    try {
      ClassReader reader = new ClassReader(classfileBuffer);
      if (alreadyWoven(reader)) {
        return null;
      }
      ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
      reader.accept(new SensorClassVisitor(writer, sensors), 0);
      return writer.toByteArray();
    } catch (Throwable failure) {
      // Never throw: the JVM would stop using this transformer for the class.
      return null;
    }
  }

  /** Whether this class already carries a {@code Taint.sink} call from an earlier pass. */
  private boolean alreadyWoven(ClassReader reader) {
    final boolean[] found = new boolean[1];
    reader.accept(
        new ClassVisitor(Opcodes.ASM9) {
          @Override
          public MethodVisitor visitMethod(
              int access, String name, String desc, String sig, String[] exceptions) {
            return new MethodVisitor(Opcodes.ASM9) {
              @Override
              public void visitMethodInsn(
                  int opcode, String owner, String method, String descriptor, boolean isInterface) {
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

  /** Prepends the {@code Taint.sink} call to each matched method. */
  private static final class SensorClassVisitor extends ClassVisitor {
    private final List<Sensor> sensors;

    SensorClassVisitor(ClassWriter delegate, List<Sensor> sensors) {
      super(Opcodes.ASM9, delegate);
      this.sensors = sensors;
    }

    @Override
    public MethodVisitor visitMethod(
        int access, String name, String desc, String signature, String[] exceptions) {
      MethodVisitor delegate = super.visitMethod(access, name, desc, signature, exceptions);
      if ((access & Opcodes.ACC_ABSTRACT) != 0 || (access & Opcodes.ACC_INTERFACE) != 0) {
        return delegate;
      }
      List<Sensor> matching = new ArrayList<Sensor>();
      for (Sensor sensor : sensors) {
        if (sensor.methodName.equals(name)) {
          matching.add(sensor);
        }
      }
      if (matching.isEmpty()) {
        return delegate;
      }
      return new SensorMethodVisitor(access, desc, delegate, matching);
    }
  }

  private static final class SensorMethodVisitor extends MethodVisitor {
    private final int access;
    private final String desc;
    private final List<Sensor> sensors;

    SensorMethodVisitor(int access, String desc, MethodVisitor delegate, List<Sensor> sensors) {
      super(Opcodes.ASM9, delegate);
      this.access = access;
      this.desc = desc;
      this.sensors = sensors;
    }

    @Override
    public void visitCode() {
      super.visitCode();
      Type[] params = Type.getArgumentTypes(desc);
      boolean isStatic = (access & Opcodes.ACC_STATIC) != 0;
      for (Sensor sensor : sensors) {
        int index = sensor.argumentIndex;
        if (index < 0 || index >= params.length) {
          continue;
        }
        Type param = params[index];
        if (param.getSort() != Type.ARRAY && param.getSort() != Type.OBJECT) {
          continue; // a primitive cannot carry taint
        }
        // Taint.sink(kind, new Object[]{arg}); the boolean result is discarded.
        super.visitLdcInsn(sensor.sinkKind);
        super.visitInsn(Opcodes.ICONST_1);
        super.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        super.visitInsn(Opcodes.DUP);
        super.visitInsn(Opcodes.ICONST_0);
        super.visitVarInsn(param.getOpcode(Opcodes.ILOAD), slotOf(params, index, isStatic));
        super.visitInsn(Opcodes.AASTORE);
        super.visitMethodInsn(
            Opcodes.INVOKESTATIC, TAINT_INTERNAL, "sink", TAINT_SINK_DESC, false);
        super.visitInsn(Opcodes.POP);
      }
    }

    @Override
    public void visitMaxs(int maxStack, int maxLocals) {
      super.visitMaxs(Math.max(maxStack, 4), maxLocals);
    }
  }

  /** Local-variable slot of a parameter, accounting for {@code this} on an instance method. */
  private static int slotOf(Type[] params, int index, boolean isStatic) {
    int slot = isStatic ? 0 : 1;
    for (int i = 0; i < index; i++) {
      slot += params[i].getSize();
    }
    return slot;
  }
}
