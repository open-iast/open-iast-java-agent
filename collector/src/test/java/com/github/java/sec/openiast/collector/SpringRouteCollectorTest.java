package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * The route collector against real bytecode: a synthetic controller carries the same
 * annotation shape Spring writes ({@code @RequestMapping} on the class, {@code @GetMapping} on
 * a method), and the reader must turn it into {@code GET /api/orders/{id}}.
 *
 * <p>The synthetic class is generated with ASM rather than depending on Spring on this test's
 * classpath: the collector only ever reads annotation descriptors, and this keeps the plugin's
 * build free of a framework dependency it does not ship.
 */
class SpringRouteCollectorTest {

  private static final String REQUEST_MAPPING =
      "Lorg/springframework/web/bind/annotation/RequestMapping;";
  private static final String GET_MAPPING =
      "Lorg/springframework/web/bind/annotation/GetMapping;";
  private static final String POST_MAPPING =
      "Lorg/springframework/web/bind/annotation/PostMapping;";

  @Test
  void classPrefixAndMethodMappingBecomeOneRoute() {
    byte[] controller = controller(
        "/api/orders",
        new Mapping[] {
          new Mapping(GET_MAPPING, "/{id}", null),
          new Mapping(POST_MAPPING, "", null)
        });
    List<SpringRouteCollector.Route> routes = new SpringRouteCollector(null).readRoutes(controller);

    assertEquals(2, routes.size());
    SpringRouteCollector.Route get = routes.get(0);
    assertEquals("GET", get.httpMethod);
    assertEquals("/api/orders/{id}", get.path);
    assertEquals("com.acme.OrderController", get.controller);
    assertEquals("findById", get.handler);

    SpringRouteCollector.Route post = routes.get(1);
    assertEquals("POST", post.httpMethod);
    assertEquals("/api/orders", post.path);
  }

  @Test
  void bareRequestMappingUsesItsRequestMethod() {
    // @RequestMapping(value = "/refund", method = RequestMethod.POST) with no verb annotation.
    byte[] controller = controller("/api/payments",
        new Mapping[] {new Mapping(REQUEST_MAPPING, "/refund", "POST")});
    List<SpringRouteCollector.Route> routes = new SpringRouteCollector(null).readRoutes(controller);
    assertEquals(1, routes.size());
    assertEquals("POST", routes.get(0).httpMethod);
    assertEquals("/api/payments/refund", routes.get(0).path);
  }

  @Test
  void parametersComeFromTheMethodDescriptor() {
    assertEquals("[]", SpringRouteCollector.parametersJson("()V"));
    assertEquals("[\"java.lang.String\",\"int\"]",
        SpringRouteCollector.parametersJson("(Ljava/lang/String;I)V"));
    assertEquals("[\"java.lang.String[]\",\"java.util.List\"]",
        SpringRouteCollector.parametersJson("([Ljava/lang/String;Ljava/util/List;)V"));
    assertEquals("[\"boolean\",\"long\"]", SpringRouteCollector.parametersJson("(ZJ)V"));
  }

  @Test
  void genericSignaturesBeatTheErasedDescriptor() {
    // List<Order> comes from the generic signature, not the erased List.
    String generic = "(Ljava/util/List<Lcom/acme/Order;>;)V";
    assertEquals("[\"java.util.List<com.acme.Order>\"]",
        SpringRouteCollector.parametersJson("(Ljava/util/List;)V", generic));
    // No signature: the erased descriptor is used.
    assertEquals("[\"java.util.List\"]",
        SpringRouteCollector.parametersJson("(Ljava/util/List;)V", null));
    // Nested generics keep both arguments.
    assertEquals("[\"java.util.Map<com.acme.Key,com.acme.Value>\"]",
        SpringRouteCollector.parametersJson("(Ljava/util/Map;)V",
            "(Ljava/util/Map<Lcom/acme/Key;Lcom/acme/Value;>;)V"));
  }

  @Test
  void aPlainClassYieldsNothing() {
    byte[] plain = plainClass();
    List<SpringRouteCollector.Route> routes = new SpringRouteCollector(null).readRoutes(plain);
    assertTrue(routes.isEmpty());
  }

  @Test
  void theSameRouteIsDedupedAcrossTwoClassLoads() {
    // The collector stores its own seen-set so a class loaded twice (a devtools reload, a
    // redeploy) does not enqueue a duplicate route report.
    CollectorRemote remote = new CollectorRemote("http://127.0.0.1:1/never", "k");
    SpringRouteCollector collector = new SpringRouteCollector(remote);
    byte[] controller = controller("/api/orders",
        new Mapping[] {new Mapping(GET_MAPPING, "/{id}", null)});
    collector.transform(controller);
    int queuedOnce = remote.queuedRouteCount();
    collector.transform(controller);
    int queuedTwice = remote.queuedRouteCount();
    assertEquals(queuedOnce, queuedTwice, "a second load of the same controller adds nothing");
    assertTrue(queuedOnce >= 1);
  }

  // --- bytecode generation ---------------------------------------------------------------

  private static byte[] controller(String classPrefix, Mapping[] methods) {
    ClassWriter cw = new ClassWriter(0);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/acme/OrderController", null,
        "java/lang/Object", null);
    AnnotationVisitor classAnn = cw.visitAnnotation(REQUEST_MAPPING, true);
    AnnotationVisitor paths = classAnn.visitArray("value");
    paths.visit(null, classPrefix);
    paths.visitEnd();
    classAnn.visitEnd();
    for (int i = 0; i < methods.length; i++) {
      String name = i == 0 ? "findById" : "handler" + i;
      MethodVisitor mv = cw.visitMethod(
          Opcodes.ACC_PUBLIC, name,
          "(Lcom/acme/Order;)V", null, null);
      mv.visitCode();
      mv.visitInsn(Opcodes.RETURN);
      mv.visitMaxs(0, 0);
      AnnotationVisitor ann = mv.visitAnnotation(methods[i].descriptor, true);
      if (!methods[i].path.isEmpty()) {
        AnnotationVisitor values = ann.visitArray("value");
        values.visit(null, methods[i].path);
        values.visitEnd();
      }
      if (methods[i].verb != null) {
        AnnotationVisitor verbValues = ann.visitArray("method");
        verbValues.visitEnum(null, "Lorg/springframework/web/bind/annotation/RequestMethod;",
            methods[i].verb);
        verbValues.visitEnd();
      }
      ann.visitEnd();
      mv.visitEnd();
    }
    cw.visitEnd();
    return cw.toByteArray();
  }

  private static byte[] plainClass() {
    ClassWriter cw = new ClassWriter(0);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/acme/Plain", null,
        "java/lang/Object", null);
    MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "run", "()V", null, null);
    mv.visitCode();
    mv.visitInsn(Opcodes.RETURN);
    mv.visitMaxs(0, 0);
    mv.visitEnd();
    cw.visitEnd();
    return cw.toByteArray();
  }

  private static final class Mapping {
    final String descriptor;
    final String path;
    final String verb;

    Mapping(String descriptor, String path, String verb) {
      this.descriptor = descriptor;
      this.path = path;
      this.verb = verb;
    }
  }

  private static final class ByteArraySink {
    byte[] bytes;

    void set(byte[] b) {
      this.bytes = b;
    }
  }
}
