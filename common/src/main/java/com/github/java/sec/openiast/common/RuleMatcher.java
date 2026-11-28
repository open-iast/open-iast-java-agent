package com.github.java.sec.openiast.common;

/**
 * A match expression that names the class and method a rule applies to.
 *
 * <p>Both halves are optional: a rule that only fixes a {@code sink} kind does not need a
 * pointcut, and a rule that only fixes a class applies to every method. When both are present
 * the rule matches a method only when both match.
 *
 * <p>{@code className} and {@code methodName} are literal names; {@code classPattern} and
 * {@code methodPattern} are Java regular expressions matched against the whole name. Literal
 * names are cheaper, so a rule should prefer them when the target is known.
 */
public final class RuleMatcher {

  private final String className;
  private final String classPattern;
  private final String methodName;
  private final String methodPattern;

  private RuleMatcher(String className, String classPattern, String methodName, String methodPattern) {
    this.className = className;
    this.classPattern = classPattern;
    this.methodName = methodName;
    this.methodPattern = methodPattern;
  }

  /** A rule that applies to every method of every class. */
  public static RuleMatcher any() {
    return new RuleMatcher(null, null, null, null);
  }

  public static Builder builder() {
    return new Builder();
  }

  public boolean hasClass() {
    return className != null || classPattern != null;
  }

  public boolean hasMethod() {
    return methodName != null || methodPattern != null;
  }

  /** Whether the class-name half of this matcher is satisfied. */
  public boolean matchesClass(String candidate) {
    if (className != null) {
      return className.equals(candidate);
    }
    if (classPattern == null) {
      return true;
    }
    return candidate != null && candidate.matches(classPattern);
  }

  /** Whether the method-name half of this matcher is satisfied. */
  public boolean matchesMethod(String candidate) {
    if (methodName != null) {
      return methodName.equals(candidate);
    }
    if (methodPattern == null) {
      return true;
    }
    return candidate != null && candidate.matches(methodPattern);
  }

  public String getClassName() {
    return className;
  }

  public String getClassPattern() {
    return classPattern;
  }

  public String getMethodName() {
    return methodName;
  }

  public String getMethodPattern() {
    return methodPattern;
  }

  @Override
  public String toString() {
    if (!hasClass()) {
      return "any";
    }
    StringBuilder out = new StringBuilder();
    out.append(className != null ? className : "~" + classPattern);
    if (hasMethod()) {
      out.append('#').append(methodName != null ? methodName : "~" + methodPattern);
    }
    return out.toString();
  }

  public static final class Builder {
    private String className;
    private String classPattern;
    private String methodName;
    private String methodPattern;

    public Builder className(String className) {
      this.className = blankToNull(className);
      return this;
    }

    public Builder classPattern(String classPattern) {
      this.classPattern = blankToNull(classPattern);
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

    public RuleMatcher build() {
      if (className == null && classPattern == null && methodName == null && methodPattern == null) {
        return any();
      }
      return new RuleMatcher(className, classPattern, methodName, methodPattern);
    }

    private static String blankToNull(String value) {
      if (value == null || value.trim().isEmpty()) {
        return null;
      }
      return value.trim();
    }
  }
}
