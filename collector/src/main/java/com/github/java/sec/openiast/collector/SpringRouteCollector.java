package com.github.java.sec.openiast.collector;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Reads Spring MVC's mapping annotations off a class's bytecode and turns them into route
 * reports. This is the "API mapping collection" the console's {@code api} level is fed from: a
 * controller method annotated {@code @GetMapping("/orders/{id}")} becomes
 * {@code GET /orders/{id} -> OrderController.findById}.
 *
 * <p><b>Why a transformer and not an interceptor.</b> Spring's mappings are class-load-time
 * metadata, not a hot path; an interceptor would only see a request that already reached the
 * handler, and a route never requested must still be collected. The base's
 * {@code registerTransformer} escape hatch is exactly for "bytecode the base has no matcher
 * for"; this is a passive read, the returned bytes are always the original class, unchanged.
 *
 * <p>Annotation-driven only: Spring's mapping model is an annotation model. A framework that
 * maps routes in XML is out of scope and can be added as a second reader without touching the
 * transformer contract.
 *
 * <p>Written for a Java 8 target (the plugin modules compile at source/target 8), so no
 * records, pattern matching or switch expressions.
 */
final class SpringRouteCollector {

  private static final String REQUEST_MAPPING =
      "Lorg/springframework/web/bind/annotation/RequestMapping;";
  private static final String GET_MAPPING =
      "Lorg/springframework/web/bind/annotation/GetMapping;";
  private static final String POST_MAPPING =
      "Lorg/springframework/web/bind/annotation/PostMapping;";
  private static final String PUT_MAPPING =
      "Lorg/springframework/web/bind/annotation/PutMapping;";
  private static final String DELETE_MAPPING =
      "Lorg/springframework/web/bind/annotation/DeleteMapping;";
  private static final String PATCH_MAPPING =
      "Lorg/springframework/web/bind/annotation/PatchMapping;";

  private final CollectorRemote remote;
  /** One entry per {@code METHOD path}, so a class loaded twice does not report twice. */
  private final Set<String> seen = ConcurrentHashMap.newKeySet();

  SpringRouteCollector(CollectorRemote remote) {
    // Null is allowed for a reader that only parses ({@link #readRoutes}); reporting needs one.
    this.remote = remote;
  }

  /**
   * The transformer body: read the class, enqueue what it maps, and return {@code null} so the
   * original bytes are used. It never throws — the JVM treats a thrown exception as "decline
   * this transformer", which would silently disable the collector for every later class.
   */
  byte[] transform(byte[] bytes) {
    try {
      if (bytes == null) {
        return null;
      }
      List<Route> routes = readRoutes(bytes);
      for (Route route : routes) {
        String key = route.httpMethod + " " + route.path;
        if (seen.add(key) && remote != null) {
          remote.addRoute(route.toJson());
        }
      }
    } catch (Throwable ignored) {
      // Reading is best-effort: a malformed class must not disable instrumentation.
    }
    return null;
  }

  /** Parse a class's controller annotations. Package-private so a test can call it directly. */
  List<Route> readRoutes(byte[] bytes) {
    List<Route> found = new ArrayList<>();
    try {
      new ClassReader(bytes).accept(
          new RouteClassVisitor(found),
          ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    } catch (Throwable ignored) {
      return found;
    }
    return found;
  }

  /** One collected route. */
  static final class Route {
    final String httpMethod;
    final String path;
    final String controller;
    final String handler;
    final String parameters;

    Route(String httpMethod, String path, String controller, String handler, String parameters) {
      this.httpMethod = httpMethod;
      this.path = path;
      this.controller = controller;
      this.handler = handler;
      this.parameters = parameters;
    }

    String toJson() {
      StringBuilder b = new StringBuilder(160);
      b.append('{');
      field(b, "httpMethod", httpMethod).append(',');
      field(b, "path", path).append(',');
      field(b, "controller", controller).append(',');
      field(b, "handler", handler).append(',');
      field(b, "parameters", parameters);
      b.append('}');
      return b.toString();
    }

    private static StringBuilder field(StringBuilder b, String k, String v) {
      b.append('"').append(k).append("\":");
      if (v == null) {
        b.append("null");
        return b;
      }
      b.append('"');
      for (int i = 0; i < v.length(); i++) {
        char c = v.charAt(i);
        if (c == '"') {
          b.append("\\\"");
        } else if (c == '\\') {
          b.append("\\\\");
        } else if (c == '\n') {
          b.append("\\n");
        } else if (c == '\r') {
          b.append("\\r");
        } else if (c == '\t') {
          b.append("\\t");
        } else {
          b.append(c);
        }
      }
      b.append('"');
      return b;
    }
  }

  /**
   * The method's parameters as a JSON array of type names, read from the JVM descriptor
   * ({@code (Ljava/lang/String;I)V}) — the same information DongTai's {@code iast_api_parameter}
   * records. Names are not in the descriptor without debug info, so only the type is captured;
   * enough for the UI to show a route's signature.
   */
  static String parametersJson(String descriptor) {
    return parametersJson(descriptor, null);
  }

  /**
   * Prefer the generic signature ({@code (Ljava/util/List<Lcom/acme/Order;>;)V}) when present,
   * so {@code List<Order>} is reported as such rather than the erased {@code List}. Falls back
   * to the erased descriptor when there is no signature (a non-generic method).
   */
  static String parametersJson(String descriptor, String signature) {
    if (signature != null && signature.startsWith("(")) {
      String generic = genericParametersJson(signature);
      if (generic != null) {
        return generic;
      }
    }
    return erasedParametersJson(descriptor);
  }

  /**
   * Parse a generic method signature's parameter list into a JSON array of type strings.
   *
   * <p>JVM generic signatures encode a class as {@code Lpkg/Name;} with type arguments inside
   * {@code <...>}. This walks the parameter list, honours bracket depth so a nested
   * {@code ;} does not end the parameter, and rewrites each encodement to a readable type.
   */
  private static String genericParametersJson(String signature) {
    try {
      int end = signature.indexOf(')');
      if (end < 0) {
        return "[]";
      }
      StringBuilder out = new StringBuilder("[");
      boolean first = true;
      int i = 1;
      while (i < end) {
        int start = i;
        int depth = 0;
        while (i < end) {
          char c = signature.charAt(i);
          if (c == '<') {
            depth++;
          } else if (c == '>') {
            depth--;
          } else if (depth == 0 && c == ';') {
            i++;
            break;
          } else if (depth == 0 && (c == '[' || c == 'T' || c == ':')) {
            // '[' starts an array prefix; T is a type variable; ':' a bound.
            if (c == ':') {
              break;
            }
          }
          i++;
        }
        // A reference parameter may continue with more array dimensions after its ';'.
        StringBuilder dims = new StringBuilder();
        while (i < end && signature.charAt(i) == '[') {
          dims.append("[]");
          i++;
        }
        String raw = signature.substring(start, i);
        String type = humaniseGeneric(raw) + dims;
        if (!first) {
          out.append(',');
        }
        out.append('"').append(type).append('"');
        first = false;
        if (i < end && signature.charAt(i) == ':') {
          while (i < end && signature.charAt(i) != ')') {
            i++;
          }
        }
      }
      return out.append(']').toString();
    } catch (Throwable ignored) {
      return null;
    }
  }

  /**
   * Turn {@code Ljava/util/List<Lcom/acme/Order;>;} into {@code java.util.List<com.acme.Order>}.
   * {@code L} is structural only at a segment start (string start, or right after {@code <}),
   * and {@code ;} only ends a segment — a blanket replace would eat the letter in "List".
   */
  private static String humaniseGeneric(String raw) {
    if (raw == null || raw.isEmpty()) {
      return "";
    }
    StringBuilder out = new StringBuilder();
    char prev = '\0';
    for (int i = 0; i < raw.length(); i++) {
      char c = raw.charAt(i);
      if (c == 'L' && (prev == '\0' || prev == '<' || prev == '>' || prev == ';')) {
        prev = c;
        continue; // drop the encodement marker
      }
      if (c == ';') {
        // A ';' ends a type argument. If the next character is another type argument (a 'L'
        // inside <...>), it is a separator: emit a comma. A ';' right before '>' or at the
        // end just closes the last argument and emits nothing.
        char next = i + 1 < raw.length() ? raw.charAt(i + 1) : '\0';
        if (next == 'L') {
          out.append(',');
        }
        prev = c;
        continue;
      }
      out.append(c == '/' ? '.' : c);
      prev = c;
    }
    return out.toString();
  }

  private static String repeat(String unit, int n) {
    StringBuilder b = new StringBuilder();
    for (int i = 0; i < n; i++) {
      b.append(unit);
    }
    return b.toString();
  }

  private static String erasedParametersJson(String descriptor) {
    if (descriptor == null || !descriptor.startsWith("(")) {
      return "[]";
    }
    int end = descriptor.indexOf(')');
    if (end < 0) {
      return "[]";
    }
    StringBuilder out = new StringBuilder("[");
    int i = 1;
    boolean first = true;
    while (i < end) {
      char c = descriptor.charAt(i);
      int arrayDepth = 0;
      while (c == '[') {
        arrayDepth++;
        i++;
        c = descriptor.charAt(i);
      }
      String type;
      int width;
      switch (c) {
        case 'B': type = "byte"; width = 1; break;
        case 'C': type = "char"; width = 1; break;
        case 'D': type = "double"; width = 1; break;
        case 'F': type = "float"; width = 1; break;
        case 'I': type = "int"; width = 1; break;
        case 'J': type = "long"; width = 1; break;
        case 'S': type = "short"; width = 1; break;
        case 'Z': type = "boolean"; width = 1; break;
        case 'V': type = "void"; width = 1; break;
        case 'L': {
          int semi = descriptor.indexOf(';', i);
          if (semi < 0) {
            return "[]";
          }
          type = descriptor.substring(i + 1, semi).replace('/', '.');
          width = semi - i + 1;
          break;
        }
        default:
          return "[]";
      }
      if (arrayDepth > 0) {
        StringBuilder dims = new StringBuilder();
        for (int d = 0; d < arrayDepth; d++) {
          dims.append("[]");
        }
        type = type + dims;
      }
      if (!first) {
        out.append(',');
      }
      out.append('"').append(type).append('"');
      first = false;
      i += width;
    }
    return out.append(']').toString();
  }

  /** Walks the class: the class-level prefix first, then each annotated method. */
  private static final class RouteClassVisitor extends ClassVisitor {
    private final List<Route> found;
    private String owner;
    /** The class-level {@code @RequestMapping} paths (Spring allows one; a list is tolerant). */
    private final List<String> classPrefixes = new ArrayList<>();

    RouteClassVisitor(List<Route> found) {
      super(Opcodes.ASM9);
      this.found = found;
    }

    @Override
    public void visit(int version, int access, String name, String signature,
                      String superName, String[] interfaces) {
      this.owner = name;
    }

    @Override
    public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
      if (REQUEST_MAPPING.equals(descriptor)) {
        return new MappingReader(new PathSink() {
          @Override
          public void accept(String path) {
            classPrefixes.add(path);
          }
        }, noVerb(), noVerbs());
      }
      return null;
    }

    @Override
    public MethodVisitor visitMethod(int access, final String name, String descriptor,
                                     String signature, String[] exceptions) {
      return new MethodVisitor(Opcodes.ASM9) {
        private String httpMethod;
        private String path;
        /** True only when a mapping annotation was actually seen: else the method is not a route. */
        private boolean mapped;

        @Override
        public AnnotationVisitor visitAnnotation(String desc, boolean visible) {
          String verb = verbOf(desc);
          final String methodVerb = verb; // null for a bare @RequestMapping
          if (verb != null || REQUEST_MAPPING.equals(desc)) {
            mapped = true;
            // The annotation itself fixes the verb (@GetMapping -> GET); a bare @RequestMapping
            // takes it from method = RequestMethod.X below.
            if (verb != null) {
              httpMethod = verb;
            }
            return new MappingReader(new PathSink() {
              @Override
              public void accept(String value) {
                path = value;
              }
            }, noVerb(), new VerbsSink() {
              @Override
              public void accept(List<String> verbs) {
                if (methodVerb == null && verbs.size() == 1) {
                  httpMethod = verbs.get(0);
                }
              }
            });
          }
          return null;
        }

        @Override
        public void visitEnd() {
          if (!mapped) {
            return; // an ordinary method: not a controller route
          }
          String verb = httpMethod == null ? "ANY" : httpMethod;
          String methodPath = path == null ? "" : path;
          List<String> fullPaths;
          if (classPrefixes.isEmpty()) {
            fullPaths = Collections.singletonList(join("", methodPath));
          } else {
            fullPaths = new ArrayList<>();
            for (String prefix : classPrefixes) {
              fullPaths.add(join(prefix, methodPath));
            }
          }
          for (String full : fullPaths) {
            if (!full.isEmpty()) {
              found.add(new Route(verb, full, owner == null ? "" : owner.replace('/', '.'),
                  name, parametersJson(descriptor, signature)));
            }
          }
        }
      };
    }
  }

  /** The HTTP verb a method-level annotation implies, or null for a bare {@code @RequestMapping}. */
  private static String verbOf(String descriptor) {
    if (GET_MAPPING.equals(descriptor)) {
      return "GET";
    }
    if (POST_MAPPING.equals(descriptor)) {
      return "POST";
    }
    if (PUT_MAPPING.equals(descriptor)) {
      return "PUT";
    }
    if (DELETE_MAPPING.equals(descriptor)) {
      return "DELETE";
    }
    if (PATCH_MAPPING.equals(descriptor)) {
      return "PATCH";
    }
    return null;
  }

  private static String join(String prefix, String path) {
    String p = prefix == null || prefix.trim().isEmpty() ? "" : prefix.trim();
    String q = path == null || path.trim().isEmpty() ? "" : path.trim();
    if (!p.isEmpty() && !p.startsWith("/")) {
      p = "/" + p;
    }
    if (!q.isEmpty() && !q.startsWith("/")) {
      q = "/" + q;
    }
    String joined = (p + q).replaceAll("/+", "/");
    return joined.isEmpty() ? "/" : joined;
  }

  private static VerbSink noVerb() {
    return new VerbSink() {
      @Override
      public void accept(String verb) {}
    };
  }

  private static VerbsSink noVerbs() {
    return new VerbsSink() {
      @Override
      public void accept(List<String> verbs) {}
    };
  }

  /**
   * Reads a mapping annotation's {@code value}/{@code path} string and its {@code method}
   * enum list ({@code RequestMethod.GET}) into the three callbacks.
   */
  private static final class MappingReader extends AnnotationVisitor {
    private final PathSink onPath;
    private final VerbSink onVerb;
    private final VerbsSink onVerbs;

    MappingReader(PathSink onPath, VerbSink onVerb, VerbsSink onVerbs) {
      super(Opcodes.ASM9);
      this.onPath = onPath;
      this.onVerb = onVerb;
      this.onVerbs = onVerbs;
    }

    @Override
    public AnnotationVisitor visitArray(String name) {
      if ("value".equals(name) || "path".equals(name)) {
        return new AnnotationVisitor(Opcodes.ASM9) {
          @Override
          public void visit(String ignored, Object value) {
            if (value instanceof String && !((String) value).trim().isEmpty()) {
              onPath.accept((String) value);
            }
          }
        };
      }
      if ("method".equals(name)) {
        return new AnnotationVisitor(Opcodes.ASM9) {
          @Override
          public void visitEnum(String ignored, String descriptor, String value) {
            if (value != null) {
              onVerbs.accept(Arrays.asList(value));
            }
          }
        };
      }
      return null;
    }

    @Override
    public void visitEnum(String name, String descriptor, String value) {
      if ("method".equals(name) && value != null) {
        onVerbs.accept(Arrays.asList(value));
      }
    }

    @Override
    public void visit(String name, Object value) {
      if (("value".equals(name) || "path".equals(name)) && value instanceof String
          && !((String) value).trim().isEmpty()) {
        onPath.accept((String) value);
      }
    }
  }

  private interface PathSink {
    void accept(String path);
  }

  private interface VerbSink {
    void accept(String verb);
  }

  private interface VerbsSink {
    void accept(List<String> verbs);
  }
}
