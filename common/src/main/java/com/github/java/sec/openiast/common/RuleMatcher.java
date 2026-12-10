package com.github.java.sec.openiast.common;

/**
 * A match expression that names the class and method a rule applies to.
 *
 * <p>Both halves are optional: a rule that only fixes a {@code sink} kind does not need a
 * pointcut, and a rule that only fixes a class applies to every method. When both are present
 * the rule matches a method only when both match.
 *
 * <p>The class half can be any of the five shapes the base's {@code ClassMatcher} supports, so a
 * rule pack can say "any {@code HttpServlet} subclass", "anything annotated
 * {@code @RestController}", "any implementor of {@code Mapper}", or a name regex, without the
 * product shipping an interceptor for it. Selection order is most-specific first:
 * {@code superClass}, {@code interfaceClass}, {@code classAnnotation}, {@code className},
 * {@code classPattern}. The method half is a literal name, a whole-name regex, or (when
 * {@code methodName} is absent and {@code methods} names them) several literal names — the latter
 * is how a rule registers on several unrelated methods without one regex per method.
 *
 * <p>{@code className} / {@code methodName} are literal names; {@code classPattern} /
 * {@code methodPattern} are Java regular expressions matched against the whole name. Literal
 * names are cheaper, so a rule should prefer them when the target is known.
 */
public final class RuleMatcher {

  private final String className;
  private final String classPattern;
  /** The FQN of a superclass ({@code HttpServlet}) a match class must extend. */
  private final String superClass;
  /** The FQN of an interface a match class must implement. */
  private final String interfaceClass;
  /** The FQN of an annotation a match class must carry. */
  private final String classAnnotation;
  private final String methodName;
  private final String methodPattern;
  /** Several literal method names; a method matches if it equals any of them. */
  private final String[] methods;

  private RuleMatcher(Builder b) {
    this.className = b.className;
    this.classPattern = b.classPattern;
    this.superClass = b.superClass;
    this.interfaceClass = b.interfaceClass;
    this.classAnnotation = b.classAnnotation;
    this.methodName = b.methodName;
    this.methodPattern = b.methodPattern;
    this.methods = b.methods == null ? new String[0] : b.methods.clone();
  }

  /** A rule that applies to every method of every class. */
  public static RuleMatcher any() {
    return builder().build();
  }

  public static Builder builder() {
    return new Builder();
  }

  public boolean hasClass() {
    return className != null
        || classPattern != null
        || superClass != null
        || interfaceClass != null
        || classAnnotation != null;
  }

  public boolean hasMethod() {
    return methodName != null || methodPattern != null || methods.length > 0;
  }

  /**
   * Whether the class half of this matcher accepts {@code candidate} by name alone.
   *
   * <p>Only the name-based shapes can be decided from a name: {@code superClass},
   * {@code interfaceClass} and {@code classAnnotation} need the loaded {@code Class}, so a caller
   * with only a name gets {@code true} (a class-name filter is an optimisation, not the decision)
   * and the woven pointcut re-checks the loaded class. {@link #matchesLoadedClass(Class)} is the
   * exact form.
   */
  public boolean matchesClass(String candidate) {
    if (className != null) {
      return className.equals(candidate);
    }
    if (classPattern != null) {
      return candidate != null && candidate.matches(classPattern);
    }
    return true;
  }

  /**
   * Whether the class half accepts a loaded class, reflectively. This is the exact answer: a
   * superclass/interface/annotation shape is decided here, not approximated from a name.
   */
  public boolean matchesLoadedClass(Class<?> candidate) {
    if (candidate == null) {
      return false;
    }
    if (className != null || classPattern != null) {
      return matchesClass(candidate.getName());
    }
    if (superClass != null) {
      // "Extends", not "is": the base's own ClassMatcher excludes the exact class, and a rule
      // saying superClass: HttpServlet means the application's servlets, not HttpServlet itself.
      for (Class<?> c = candidate.getSuperclass(); c != null; c = c.getSuperclass()) {
        if (c.getName().equals(superClass)) {
          return true;
        }
      }
      return false;
    }
    if (interfaceClass != null) {
      return implementsInterface(candidate, interfaceClass);
    }
    if (classAnnotation != null) {
      Class<?> annotation = classOf(candidate, classAnnotation);
      return annotation != null && candidate.isAnnotationPresent(
          annotation.asSubclass(java.lang.annotation.Annotation.class));
    }
    return true;
  }

  /** Whether the method half accepts {@code candidate}. */
  public boolean matchesMethod(String candidate) {
    if (methodName != null) {
      return methodName.equals(candidate);
    }
    if (methodPattern != null) {
      return candidate != null && candidate.matches(methodPattern);
    }
    if (methods.length > 0) {
      for (String method : methods) {
        if (method.equals(candidate)) {
          return true;
        }
      }
      return false;
    }
    return true;
  }

  public String getClassName() {
    return className;
  }

  public String getClassPattern() {
    return classPattern;
  }

  public String getSuperClass() {
    return superClass;
  }

  public String getInterfaceClass() {
    return interfaceClass;
  }

  public String getClassAnnotation() {
    return classAnnotation;
  }

  public String getMethodName() {
    return methodName;
  }

  public String getMethodPattern() {
    return methodPattern;
  }

  public String[] getMethods() {
    return methods.clone();
  }

  @Override
  public String toString() {
    if (!hasClass()) {
      return "any";
    }
    StringBuilder out = new StringBuilder();
    if (className != null) {
      out.append(className);
    } else if (classPattern != null) {
      out.append('~').append(classPattern);
    } else if (superClass != null) {
      out.append("extends ").append(superClass);
    } else if (interfaceClass != null) {
      out.append("implements ").append(interfaceClass);
    } else {
      out.append('@').append(classAnnotation);
    }
    if (hasMethod()) {
      out.append('#');
      if (methodName != null) {
        out.append(methodName);
      } else if (methodPattern != null) {
        out.append('~').append(methodPattern);
      } else {
        out.append(methods[0]);
        if (methods.length > 1) {
          out.append("+").append(methods.length - 1);
        }
      }
    }
    return out.toString();
  }

  private static boolean implementsInterface(Class<?> candidate, String interfaceName) {
    for (Class<?> c = candidate; c != null; c = c.getSuperclass()) {
      for (Class<?> iface : c.getInterfaces()) {
        if (iface.getName().equals(interfaceName) || implementsInterface(iface, interfaceName)) {
          return true;
        }
      }
    }
    return false;
  }

  private static Class<?> classOf(Class<?> from, String name) {
    try {
      return Class.forName(name, false, from.getClassLoader());
    } catch (Throwable unavailable) {
      try {
        return Class.forName(name, false, Thread.currentThread().getContextClassLoader());
      } catch (Throwable ignored) {
        return null; // unresolvable: the annotation shape simply does not match
      }
    }
  }

  public static final class Builder {
    private String className;
    private String classPattern;
    private String superClass;
    private String interfaceClass;
    private String classAnnotation;
    private String methodName;
    private String methodPattern;
    private String[] methods;

    public Builder className(String className) {
      this.className = blankToNull(className);
      return this;
    }

    public Builder classPattern(String classPattern) {
      this.classPattern = blankToNull(classPattern);
      return this;
    }

    public Builder superClass(String superClass) {
      this.superClass = blankToNull(superClass);
      return this;
    }

    public Builder interfaceClass(String interfaceClass) {
      this.interfaceClass = blankToNull(interfaceClass);
      return this;
    }

    public Builder classAnnotation(String classAnnotation) {
      this.classAnnotation = blankToNull(classAnnotation);
      return this;
    }

    public Builder methodName(String methodName) {
      this.methodName = blankToNull(methodName);
      return this;
    }

    public Builder methodPattern(String methodPattern) {
      this.methodPattern = blankToNull(methodPattern);
      return this;
    }

    /** Several literal method names; a method matches if it equals any of them. */
    public Builder methods(java.util.List<String> methods) {
      if (methods == null || methods.isEmpty()) {
        return this;
      }
      java.util.List<String> kept = new java.util.ArrayList<String>();
      for (String method : methods) {
        String trimmed = blankToNull(method);
        if (trimmed != null) {
          kept.add(trimmed);
        }
      }
      this.methods = kept.isEmpty() ? null : kept.toArray(new String[0]);
      return this;
    }

    public RuleMatcher build() {
      boolean anyClass = className == null && classPattern == null
          && superClass == null && interfaceClass == null && classAnnotation == null;
      boolean anyMethod = methodName == null && methodPattern == null && methods == null;
      if (anyClass && anyMethod) {
        return new RuleMatcher(new Builder());
      }
      return new RuleMatcher(this);
    }

    private static String blankToNull(String value) {
      if (value == null || value.trim().isEmpty()) {
        return null;
      }
      return value.trim();
    }
  }
}
