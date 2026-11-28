package com.github.java.sec.openiast.common;

/**
 * A sink the product knows how to grade: the engine's sink label, the rule that covers it, and how
 * severe reaching it is.
 */
public final class SinkEntry {

  private final String sinkKind;
  private final String ruleId;
  private final Severity severity;
  private final String description;

  private SinkEntry(Builder builder) {
    this.sinkKind = builder.sinkKind;
    this.ruleId = builder.ruleId;
    this.severity = builder.severity == null ? Severity.MEDIUM : builder.severity;
    this.description = builder.description;
  }

  public static Builder builder() {
    return new Builder();
  }

  public String getSinkKind() {
    return sinkKind;
  }

  public String getRuleId() {
    return ruleId;
  }

  public Severity getSeverity() {
    return severity;
  }

  public String getDescription() {
    return description;
  }

  public static final class Builder {
    private String sinkKind;
    private String ruleId;
    private Severity severity;
    private String description;

    public Builder sinkKind(String sinkKind) {
      this.sinkKind = sinkKind;
      return this;
    }

    public Builder ruleId(String ruleId) {
      this.ruleId = ruleId;
      return this;
    }

    public Builder severity(Severity severity) {
      this.severity = severity;
      return this;
    }

    public Builder description(String description) {
      this.description = description;
      return this;
    }

    public SinkEntry build() {
      if (sinkKind == null || sinkKind.isEmpty()) {
        throw new IllegalArgumentException("sink kind is required");
      }
      return new SinkEntry(this);
    }
  }
}
