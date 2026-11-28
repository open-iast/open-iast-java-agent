package com.github.java.sec.openiast.common;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * One finding: a tainted source reached a sink. This is the product's own record, richer than the
 * base's {@code iast-finding} event because it carries the rule that graded it.
 *
 * <p>Fields mirror the base event's attributes ({@code source}, {@code sink}, {@code argument},
 * {@code start}, {@code end}, {@code callerClass}, {@code callerMethod}, {@code callerLine}) and
 * add what the product decides: {@code ruleId}, {@code severity}, {@code description}.
 *
 * <p>{@link #toJson()} is hand-written so the core plugin can export a finding without pulling a
 * JSON library into the agent's plugin class loader; the collector and tooling may read
 * {@link #toMap()} instead.
 */
public final class Finding {

  private final String ruleId;
  private final RuleKind kind;
  private final Severity severity;
  private final String sinkKind;
  private final String source;
  private final String argument;
  private final int start;
  private final int end;
  private final String className;
  private final String methodName;
  private final int lineNumber;
  private final String traceId;
  private final String spanId;
  private final long timestampMs;
  private final String description;

  private Finding(Builder builder) {
    this.ruleId = builder.ruleId;
    this.kind = builder.kind;
    this.severity = builder.severity == null ? Severity.MEDIUM : builder.severity;
    this.sinkKind = builder.sinkKind;
    this.source = builder.source;
    this.argument = builder.argument;
    this.start = builder.start;
    this.end = builder.end;
    this.className = builder.className;
    this.methodName = builder.methodName;
    this.lineNumber = builder.lineNumber;
    this.traceId = builder.traceId;
    this.spanId = builder.spanId;
    this.timestampMs = builder.timestampMs;
    this.description = builder.description;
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

  public Severity getSeverity() {
    return severity;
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

  public String getTraceId() {
    return traceId;
  }

  public String getSpanId() {
    return spanId;
  }

  public long getTimestampMs() {
    return timestampMs;
  }

  public String getDescription() {
    return description;
  }

  /** A stable key for de-duplicating the same finding reported more than once in a trace. */
  public String dedupeKey() {
    return (traceId == null ? "" : traceId)
        + '|' + ruleId
        + '|' + source
        + '|' + sinkKind
        + '|' + className
        + '.' + methodName
        + ':' + lineNumber;
  }

  public Map<String, Object> toMap() {
    Map<String, Object> map = new LinkedHashMap<String, Object>();
    map.put("ruleId", ruleId);
    map.put("kind", kind == null ? null : kind.name());
    map.put("severity", severity.name());
    map.put("sink", sinkKind);
    map.put("source", source);
    map.put("argument", argument);
    map.put("start", start);
    map.put("end", end);
    map.put("className", className);
    map.put("methodName", methodName);
    map.put("line", lineNumber);
    map.put("traceId", traceId);
    map.put("spanId", spanId);
    map.put("timestamp", timestampMs);
    map.put("description", description);
    return map;
  }

  public String toJson() {
    StringBuilder out = new StringBuilder(256);
    out.append('{');
    appendJson(out, "ruleId", ruleId).append(',');
    appendJson(out, "kind", kind == null ? null : kind.name()).append(',');
    appendJson(out, "severity", severity.name()).append(',');
    appendJson(out, "sink", sinkKind).append(',');
    appendJson(out, "source", source).append(',');
    appendJson(out, "argument", argument).append(',');
    out.append("\"start\":").append(start).append(',');
    out.append("\"end\":").append(end).append(',');
    appendJson(out, "className", className).append(',');
    appendJson(out, "methodName", methodName).append(',');
    out.append("\"line\":").append(lineNumber).append(',');
    appendJson(out, "traceId", traceId).append(',');
    appendJson(out, "spanId", spanId).append(',');
    out.append("\"timestamp\":").append(timestampMs);
    if (description != null) {
      out.append(',');
      appendJson(out, "description", description);
    }
    out.append('}');
    return out.toString();
  }

  @Override
  public String toString() {
    return "[" + severity + "] " + ruleId + ": " + source + " -> " + sinkKind
        + (className != null ? " at " + className + "." + methodName + ":" + lineNumber : "");
  }

  private static StringBuilder appendJson(StringBuilder out, String key, String value) {
    out.append('"').append(key).append("\":");
    if (value == null) {
      out.append("null");
    } else {
      out.append('"');
      for (int i = 0; i < value.length(); i++) {
        char c = value.charAt(i);
        switch (c) {
          case '"':
            out.append("\\\"");
            break;
          case '\\':
            out.append("\\\\");
            break;
          case '\n':
            out.append("\\n");
            break;
          case '\r':
            out.append("\\r");
            break;
          case '\t':
            out.append("\\t");
            break;
          default:
            if (c < 0x20) {
              out.append(String.format("\\u%04x", (int) c));
            } else {
              out.append(c);
            }
        }
      }
      out.append('"');
    }
    return out;
  }

  public static final class Builder {
    private String ruleId;
    private RuleKind kind;
    private Severity severity;
    private String sinkKind;
    private String source;
    private String argument;
    private int start;
    private int end;
    private String className;
    private String methodName;
    private int lineNumber = -1;
    private String traceId;
    private String spanId;
    private long timestampMs;
    private String description;

    public Builder ruleId(String ruleId) {
      this.ruleId = ruleId;
      return this;
    }

    public Builder kind(RuleKind kind) {
      this.kind = kind;
      return this;
    }

    public Builder severity(Severity severity) {
      this.severity = severity;
      return this;
    }

    public Builder sinkKind(String sinkKind) {
      this.sinkKind = sinkKind;
      return this;
    }

    public Builder source(String source) {
      this.source = source;
      return this;
    }

    public Builder argument(String argument) {
      this.argument = argument;
      return this;
    }

    public Builder slice(int start, int end) {
      this.start = start;
      this.end = end;
      return this;
    }

    public Builder callSite(String className, String methodName, int lineNumber) {
      this.className = className;
      this.methodName = methodName;
      this.lineNumber = lineNumber;
      return this;
    }

    public Builder trace(String traceId, String spanId) {
      this.traceId = traceId;
      this.spanId = spanId;
      return this;
    }

    public Builder timestampMs(long timestampMs) {
      this.timestampMs = timestampMs;
      return this;
    }

    public Builder description(String description) {
      this.description = description;
      return this;
    }

    public Finding build() {
      return new Finding(this);
    }
  }
}
