package com.github.java.sec.openiast.common;

/**
 * One declarative rule, loaded from {@code rules.yml} or built by a plugin in code.
 *
 * <p>The base models everything as an interceptor; the product models it as data. One rule says
 * <em>what kind</em> of hook it is ({@link RuleKind}), <em>where</em> it applies
 * ({@link RuleMatcher}), and <em>what it does</em>: a source tags an argument, a sink asks the
 * engine whether a tainted value reached it, a sanitiser clears the mark. Keeping the decision in
 * a rule file, not in interceptor code, is what lets a rule pack ship separately from the plugin.
 *
 * <p>All fields are optional except {@code id} and {@code kind}; a rule that omits a field falls
 * back to the kind's default (a source tags the arguments named by {@code arguments}, a sink
 * checks the arguments named by {@code arguments}, a sanitiser clears its return value).
 */
public final class Rule {

  private final String id;
  private final RuleKind kind;
  private final RuleMatcher matcher;
  private final String sinkKind;
  private final String sourceLabel;
  private final String severity;
  private final String description;
  private final String[] arguments;
  private final boolean fromArgument;
  private final boolean fromReturnValue;
  private final boolean sensor;
  private final boolean enabled;
  private final java.util.List<TaintPosition> positions;
  private final java.util.List<TaintPosition> targets;
  private final java.util.List<TaintTag> tags;
  private final java.util.List<TaintTag> untags;
  private final String tag; // for a sanitiser: the encoding tag it proves

  Rule(Builder builder) {
    this.id = builder.id;
    this.kind = builder.kind;
    this.matcher = builder.matcher == null ? RuleMatcher.any() : builder.matcher;
    this.sinkKind = builder.sinkKind;
    this.sourceLabel = builder.sourceLabel;
    this.severity = builder.severity;
    this.description = builder.description;
    this.arguments = builder.arguments == null ? new String[0] : builder.arguments.clone();
    this.fromArgument = builder.fromArgument;
    this.fromReturnValue = builder.fromReturnValue;
    this.sensor = builder.sensor;
    this.enabled = builder.enabled;
    this.positions = positionsOf(builder);
    this.targets = builder.targets == null
        ? java.util.Collections.<TaintPosition>emptyList()
        : java.util.Collections.unmodifiableList(new java.util.ArrayList<TaintPosition>(builder.targets));
    this.tags = builder.tags == null
        ? java.util.Collections.<TaintTag>emptyList()
        : java.util.Collections.unmodifiableList(new java.util.ArrayList<TaintTag>(builder.tags));
    this.untags = builder.untags == null
        ? java.util.Collections.<TaintTag>emptyList()
        : java.util.Collections.unmodifiableList(new java.util.ArrayList<TaintTag>(builder.untags));
    this.tag = builder.tag;
  }

  /** Tags a value must carry for this sink to fire (the vuln type's required tags). */
  public java.util.List<TaintTag> getTags() {
    return tags;
  }

  /** Tags that exempt a value from this sink (the vuln type's disallowed tags). */
  public java.util.List<TaintTag> getUntags() {
    return untags;
  }

  /** For a sanitiser: the encoding tag it proves (e.g. {@code html-encoded}), or null. */
  public String getTag() {
    return tag;
  }

  /**
   * The source of truth for which call slots this rule reads or writes.
   *
   * <p>Resolution order, most explicit first:
   * <ol>
   *   <li>an explicit {@code positions:} list;
   *   <li>the legacy {@code arguments:} list, mapped to zero-based parameters;
   *   <li>the {@code fromArgument} / {@code fromReturnValue} booleans, mapped to
   *       {@code [R]} or a wildcard;
   *   <li>for a sink, an empty list meaning "every argument".
   * </ol>
   */
  private static java.util.List<TaintPosition> positionsOf(Builder builder) {
    if (builder.positions != null && !builder.positions.isEmpty()) {
      return new java.util.ArrayList<TaintPosition>(builder.positions);
    }
    if (builder.arguments != null && builder.arguments.length > 0) {
      java.util.List<TaintPosition> mapped = new java.util.ArrayList<TaintPosition>();
      for (String raw : builder.arguments) {
        try {
          mapped.add(TaintPosition.parse(raw.trim()));
        } catch (RuntimeException ignored) {
          // A non-positional argument name is not a slot; the caller reports it elsewhere.
        }
      }
      if (!mapped.isEmpty()) {
        return mapped;
      }
    }
    java.util.List<TaintPosition> fallback = new java.util.ArrayList<TaintPosition>();
    if (builder.fromReturnValue) {
      fallback.add(TaintPosition.returnValue());
    }
    return fallback;
  }

  public static Builder builder() {
    return new Builder();
  }

  public String getId() {
    return id;
  }

  public RuleKind getKind() {
    return kind;
  }

  public RuleMatcher getMatcher() {
    return matcher;
  }

  /**
   * For a {@link RuleKind#SINK} rule: the engine's sink label recorded on the finding
   * ({@code sql}, {@code command-execution}, or a product label such as {@code xss}).
   */
  public String getSinkKind() {
    return sinkKind;
  }

  /**
   * For a {@link RuleKind#SOURCE} rule: the taint label written on the tagged value. When null the
   * label is derived from the rule id and the matched method, so a rule need not repeat itself.
   */
  public String getSourceLabel() {
    return sourceLabel;
  }

  /** Severity as declared in rules.yml; parsed by the reporter with a kind-specific default. */
  public String getSeverity() {
    return severity;
  }

  public String getDescription() {
    return description;
  }

  /**
   * Zero-based argument indexes this rule reads, as strings the plugin resolves lazily. Empty means
   * "all arguments" for a sink and "the single String argument whose value is attacker data" for a
   * source.
   */
  public String[] getArguments() {
    return arguments.clone();
  }

  /** True when a source's label should be copied from a tainted argument onto its return value. */
  public boolean isFromArgument() {
    return fromArgument;
  }

  /** True when a source also tags its own return value (a function that reads attacker input). */
  public boolean isFromReturnValue() {
    return fromReturnValue;
  }

  /**
   * True when this sink rule is best wired by the sensor transformer (a check of an argument
   * before the call body runs) rather than by a registry interceptor (an after-the-fact check).
   * Both can be set; the transformer half is independent of the interceptor half.
   */
  public boolean isSensor() {
    return sensor;
  }

  public boolean isEnabled() {
    return enabled;
  }

  /**
   * The call slots this rule reads or writes, in priority order. A sink checks the first
   * position that is tainted; a source tags or propagates the positions it names. Empty means
   * "every argument" for a sink.
   */
  public java.util.List<TaintPosition> getPositions() {
    return new java.util.ArrayList<TaintPosition>(positions);
  }

  /**
   * For a {@link RuleKind#PROPAGATOR}: where the taint lands. The {@code positions} are the
   * sources; {@code targets} are the destinations (the return value, a written field, or a
   * container element). Empty for every other kind.
   */
  public java.util.List<TaintPosition> getTargets() {
    return new java.util.ArrayList<TaintPosition>(targets);
  }

  @Override
  public String toString() {
    return id + "[" + kind + " " + matcher + "]";
  }

  public static final class Builder {
    private String id;
    private RuleKind kind;
    private RuleMatcher matcher;
    private String sinkKind;
    private String sourceLabel;
    private String severity;
    private String description;
    private String[] arguments;
    private boolean fromArgument;
    private boolean fromReturnValue;
    private boolean sensor;
    private boolean enabled = true;
    private java.util.List<TaintPosition> positions;
    private java.util.List<TaintPosition> targets;
    private java.util.List<TaintTag> tags;
    private java.util.List<TaintTag> untags;
    private String tag;

    public Builder id(String id) {
      this.id = id;
      return this;
    }

    public Builder kind(RuleKind kind) {
      this.kind = kind;
      return this;
    }

    public Builder matcher(RuleMatcher matcher) {
      this.matcher = matcher;
      return this;
    }

    public Builder sinkKind(String sinkKind) {
      this.sinkKind = sinkKind;
      return this;
    }

    public Builder sourceLabel(String sourceLabel) {
      this.sourceLabel = sourceLabel;
      return this;
    }

    public Builder severity(String severity) {
      this.severity = severity;
      return this;
    }

    public Builder description(String description) {
      this.description = description;
      return this;
    }

    public Builder arguments(String... arguments) {
      this.arguments = arguments;
      return this;
    }

    public Builder positions(java.util.List<TaintPosition> positions) {
      this.positions = positions;
      return this;
    }

    public Builder positions(TaintPosition... positions) {
      this.positions = new java.util.ArrayList<TaintPosition>(java.util.Arrays.asList(positions));
      return this;
    }

    public Builder targets(java.util.List<TaintPosition> targets) {
      this.targets = targets;
      return this;
    }

    public Builder targets(TaintPosition... targets) {
      this.targets = new java.util.ArrayList<TaintPosition>(java.util.Arrays.asList(targets));
      return this;
    }

    public Builder fromArgument(boolean fromArgument) {
      this.fromArgument = fromArgument;
      return this;
    }

    public Builder fromReturnValue(boolean fromReturnValue) {
      this.fromReturnValue = fromReturnValue;
      return this;
    }

    public Builder sensor(boolean sensor) {
      this.sensor = sensor;
      return this;
    }

    public Builder enabled(boolean enabled) {
      this.enabled = enabled;
      return this;
    }

    public Builder tags(java.util.List<TaintTag> tags) {
      this.tags = tags;
      return this;
    }

    public Builder untags(java.util.List<TaintTag> untags) {
      this.untags = untags;
      return this;
    }

    public Builder tag(String tag) {
      this.tag = tag;
      return this;
    }

    public Rule build() {
      if (id == null || id.trim().isEmpty()) {
        throw new IllegalArgumentException("rule id is required");
      }
      if (kind == null) {
        throw new IllegalArgumentException("rule " + id + " has no kind");
      }
      return new Rule(this);
    }
  }
}
