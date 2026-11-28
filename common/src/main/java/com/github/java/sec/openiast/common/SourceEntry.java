package com.github.java.sec.openiast.common;

/**
 * A source the product knows about beyond what the base captures: a place attacker data enters the
 * application. Unlike a {@link SinkEntry} (a label on a finding), a source is a place to *tag* a
 * value, so it names how to tag.
 *
 * <p>Two shapes are supported, which is what most frameworks need:
 * <ul>
 *   <li>{@code ARGUMENT} — the value is in one of the method's arguments (a JSON binder, a
 *       {@code @RequestBody} method, a decoder). The rule tags every argument whose runtime type
 *       is a String or a container of Strings.
 *   <li>{@code RETURN} — the value is the method's return value (a parser, a decoder, a session
 *       lookup). The rule tags the return value after the method runs.
 * </ul>
 *
 * <p>An {@code ARGUMENT_FROM_RETURN} propagator (a mapper that returns input-derived data) is the
 * RETURN shape applied to the return value with its source copied from the arguments; that is
 * expressed on {@link Rule#isFromArgument()}, not here.
 */
public final class SourceEntry {

  public enum Shape {
    ARGUMENT,
    RETURN
  }

  private final String id;
  private final RuleMatcher matcher;
  private final Shape shape;
  private final String label;
  private final Severity severity;

  private SourceEntry(Builder builder) {
    this.id = builder.id;
    this.matcher = builder.matcher == null ? RuleMatcher.any() : builder.matcher;
    this.shape = builder.shape == null ? Shape.ARGUMENT : builder.shape;
    this.label = builder.label;
    this.severity = builder.severity == null ? Severity.HIGH : builder.severity;
  }

  public static Builder builder() {
    return new Builder();
  }

  public String getId() {
    return id;
  }

  public RuleMatcher getMatcher() {
    return matcher;
  }

  public Shape getShape() {
    return shape;
  }

  /** The taint label written on the tagged value; derived from the id when null. */
  public String getLabel() {
    return label;
  }

  public Severity getSeverity() {
    return severity;
  }

  public static final class Builder {
    private String id;
    private RuleMatcher matcher;
    private Shape shape;
    private String label;
    private Severity severity;

    public Builder id(String id) {
      this.id = id;
      return this;
    }

    public Builder matcher(RuleMatcher matcher) {
      this.matcher = matcher;
      return this;
    }

    public Builder shape(Shape shape) {
      this.shape = shape;
      return this;
    }

    public Builder label(String label) {
      this.label = label;
      return this;
    }

    public Builder severity(Severity severity) {
      this.severity = severity;
      return this;
    }

    public SourceEntry build() {
      if (id == null || id.isEmpty()) {
        throw new IllegalArgumentException("source id is required");
      }
      return new SourceEntry(this);
    }
  }
}
