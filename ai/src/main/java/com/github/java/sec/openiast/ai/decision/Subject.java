package com.github.java.sec.openiast.ai.decision;

/**
 * One thing that can be judged. A feature describes its subject as plain text (what the finding
 * is) plus optional structured signals (the numbers a deterministic rule scores on). The decision
 * engine does not know what an "IAST finding" is — it judges whatever the feature hands it.
 */
public final class Subject {

  private final String id;
  private final String category;
  private final String description;
  private final String payload;
  private final java.util.Map<String, Object> signals;

  private Subject(Builder b) {
    this.id = b.id;
    this.category = b.category;
    this.description = b.description;
    this.payload = b.payload;
    this.signals = b.signals == null
        ? java.util.Collections.<String, Object>emptyMap()
        : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<String, Object>(b.signals));
  }

  public static Builder builder() {
    return new Builder();
  }

  public String getId() { return id; }
  /** A feature-defined class of subject, e.g. a vulnerability kind; the rules key on it. */
  public String getCategory() { return category; }
  public String getDescription() { return description; }
  /** The value/content the judgement looks at (may be null). */
  public String getPayload() { return payload; }
  public java.util.Map<String, Object> getSignals() { return signals; }

  public static final class Builder {
    private String id;
    private String category;
    private String description;
    private String payload;
    private java.util.Map<String, Object> signals;

    public Builder id(String v) { this.id = v; return this; }
    public Builder category(String v) { this.category = v; return this; }
    public Builder description(String v) { this.description = v; return this; }
    public Builder payload(String v) { this.payload = v; return this; }
    public Builder signals(java.util.Map<String, Object> v) { this.signals = v; return this; }

    public Subject build() {
      return new Subject(this);
    }
  }
}
