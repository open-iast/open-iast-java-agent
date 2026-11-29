package com.github.java.sec.openiast.common;

/**
 * A finding as the triage layer sees it: everything the raw taint event carried, plus the call
 * stack, shaped so a model (heuristic or LLM) can judge it without reaching back into the engine.
 *
 * <p>Triage is a product decision, not a taint fact: it answers "is this flow worth reporting", on
 * top of "this flow exists" which the taint engine already settled.
 */
public final class TriageRequest {

  private final String ruleId;
  private final RuleKind kind;
  private final String sinkKind;
  private final String source;
  private final String argument;
  private final int start;
  private final int end;
  private final String className;
  private final String methodName;
  private final int lineNumber;
  private final String[] stack;
  private final String description;

  private TriageRequest(Builder b) {
    this.ruleId = b.ruleId;
    this.kind = b.kind;
    this.sinkKind = b.sinkKind;
    this.source = b.source;
    this.argument = b.argument;
    this.start = b.start;
    this.end = b.end;
    this.className = b.className;
    this.methodName = b.methodName;
    this.lineNumber = b.lineNumber;
    this.stack = b.stack == null ? new String[0] : b.stack.clone();
    this.description = b.description;
  }

  public static Builder builder() {
    return new Builder();
  }

  public String getRuleId() {
    return ruleId;
  }

  public RuleKind getKind() {
    return kind;
  }

  public String getSinkKind() {
    return sinkKind;
  }

  public String getSource() {
    return source;
  }

  public String getArgument() {
    return argument;
  }

  public int getStart() {
    return start;
  }

  public int getEnd() {
    return end;
  }

  public String getClassName() {
    return className;
  }

  public String getMethodName() {
    return methodName;
  }

  public int getLineNumber() {
    return lineNumber;
  }

  public String[] getStack() {
    return stack.clone();
  }

  public String getDescription() {
    return description;
  }

  /** Whether the attacker controls the whole value (the slice spans the argument). */
  public boolean sliceCoversWholeValue() {
    return argument != null && start == 0 && end >= argument.length();
  }

  public static final class Builder {
    private String ruleId;
    private RuleKind kind;
    private String sinkKind;
    private String source;
    private String argument;
    private int start;
    private int end;
    private String className;
    private String methodName;
    private int lineNumber = -1;
    private String[] stack;
    private String description;

    public Builder ruleId(String v) { this.ruleId = v; return this; }
    public Builder kind(RuleKind v) { this.kind = v; return this; }
    public Builder sinkKind(String v) { this.sinkKind = v; return this; }
    public Builder source(String v) { this.source = v; return this; }
    public Builder argument(String v) { this.argument = v; return this; }
    public Builder slice(int s, int e) { this.start = s; this.end = e; return this; }
    public Builder callSite(String c, String m, int l) {
      this.className = c; this.methodName = m; this.lineNumber = l; return this;
    }
    public Builder stack(String[] s) { this.stack = s; return this; }
    public Builder description(String d) { this.description = d; return this; }

    public TriageRequest build() {
      return new TriageRequest(this);
    }
  }
}
