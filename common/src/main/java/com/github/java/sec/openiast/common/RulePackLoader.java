package com.github.java.sec.openiast.common;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Loads a rule pack from YAML. This is the product's counterpart to the base's YAML interceptor
 * config: instead of naming interceptor classes, it names rules, and the core plugin turns each
 * rule into the interceptor the base understands.
 *
 * <p>The file has four optional sections:
 *
 * <pre>
 * sources:
 *   - id: json-body
 *     className: com.example.JsonBodyReader
 *     methodName: read
 *     shape: RETURN            # or ARGUMENT (default)
 *     label: http.body.json
 *     severity: HIGH
 *
 * sinks:
 *   - id: template-sink
 *     className: com.example.TemplateEngine
 *     methodName: render
 *     sinkKind: template
 *     severity: HIGH
 *     arguments: [0]           # default: every argument
 *     description: "Template injection."
 *
 * sanitizers:
 *   - id: html-escape
 *     className: com.example.Encoder
 *     methodName: escapeHtml
 *
 * grader:
 *   sql:
 *     ruleId: sql-injection
 *     severity: HIGH
 *   command-execution:
 *     ruleId: command-injection
 *     severity: CRITICAL
 * </pre>
 *
 * <p>A malformed entry is skipped with a line in the result's {@code warnings}, so one bad rule
 * does not stop the pack from loading.
 */
public final class RulePackLoader {

  /** The result of a load: the rule set, the sink catalogue, and any entries that were skipped. */
  public static final class Loaded {
    private final RuleSet rules;
    private final SinkCatalog sinks;
    private final SourceCatalog sources;
    private final List<String> warnings;

    Loaded(RuleSet rules, SinkCatalog sinks, SourceCatalog sources, List<String> warnings) {
      this.rules = rules;
      this.sinks = sinks;
      this.sources = sources;
      this.warnings = warnings;
    }

    public RuleSet getRules() {
      return rules;
    }

    public SinkCatalog getSinks() {
      return sinks;
    }

    public SourceCatalog getSources() {
      return sources;
    }

    public List<String> getWarnings() {
      return warnings;
    }
  }

  private RulePackLoader() {}

  public static Loaded load(InputStream in) throws IOException {
    byte[] bytes = readFully(in);
    return loadFromString(new String(bytes, StandardCharsets.UTF_8));
  }

  @SuppressWarnings("unchecked")
  public static Loaded loadFromString(String yamlText) {
    Yaml yaml = new Yaml(new SafeConstructor(new org.yaml.snakeyaml.LoaderOptions()));
    Object rootObject = yaml.load(yamlText);
    List<String> warnings = new ArrayList<String>();
    if (rootObject == null) {
      return new Loaded(RuleSet.empty(), SinkCatalog.defaults(), SourceCatalog.of(Collections2
          .emptyList()), warnings);
    }
    if (!(rootObject instanceof Map)) {
      warnings.add("rule pack root is not a map; ignoring");
      return new Loaded(RuleSet.empty(), SinkCatalog.defaults(), SourceCatalog.of(Collections2
          .emptyList()), warnings);
    }
    Map<String, Object> root = (Map<String, Object>) rootObject;

    List<Rule> rules = new ArrayList<Rule>();
    List<SinkEntry> sinks = new ArrayList<SinkEntry>();
    List<SourceEntry> sources = new ArrayList<SourceEntry>();

    List<Map<String, Object>> sourceMaps = asList(root.get("sources"));
    for (Map<String, Object> map : sourceMaps) {
      try {
        SourceEntry entry = parseSource(map);
        sources.add(entry);
        rules.add(toSourceRule(entry));
      } catch (RuntimeException e) {
        warnings.add("source entry skipped: " + e.getMessage());
      }
    }

    List<Map<String, Object>> sinkMaps = asList(root.get("sinks"));
    for (Map<String, Object> map : sinkMaps) {
      try {
        Rule rule = parseSinkRule(map);
        rules.add(rule);
      } catch (RuntimeException e) {
        warnings.add("sink entry skipped: " + e.getMessage());
      }
    }

    List<Map<String, Object>> propagatorMaps = asList(root.get("propagators"));
    for (Map<String, Object> map : propagatorMaps) {
      try {
        rules.add(parsePropagatorRule(map));
      } catch (RuntimeException e) {
        warnings.add("propagator entry skipped: " + e.getMessage());
      }
    }

    List<Map<String, Object>> idorMaps = asList(root.get("idor"));
    for (Map<String, Object> map : idorMaps) {
      try {
        rules.add(parseObjectAccessRule(map, RuleKind.IDOR));
      } catch (RuntimeException e) {
        warnings.add("idor entry skipped: " + e.getMessage());
      }
    }

    List<Map<String, Object>> authorizerMaps = asList(root.get("authorizers"));
    for (Map<String, Object> map : authorizerMaps) {
      try {
        rules.add(parseObjectAccessRule(map, RuleKind.AUTHORIZER));
      } catch (RuntimeException e) {
        warnings.add("authorizer entry skipped: " + e.getMessage());
      }
    }

    List<Map<String, Object>> sanitizerMaps = asList(root.get("sanitizers"));
    for (Map<String, Object> map : sanitizerMaps) {
      try {
        rules.add(parseSanitizerRule(map));
      } catch (RuntimeException e) {
        warnings.add("sanitizer entry skipped: " + e.getMessage());
      }
    }

    SinkCatalog catalog = SinkCatalog.defaults();
    Object grader = root.get("grader");
    if (grader instanceof Map) {
      List<SinkEntry> graded = new ArrayList<SinkEntry>();
      for (Map.Entry<String, Object> e : ((Map<String, Object>) grader).entrySet()) {
        if (e.getValue() instanceof Map) {
          Map<String, Object> spec = (Map<String, Object>) e.getValue();
          graded.add(
              SinkEntry.builder()
                  .sinkKind(e.getKey())
                  .ruleId(str(spec.get("ruleId"), e.getKey()))
                  .severity(Severity.parse(str(spec.get("severity"), null), Severity.MEDIUM))
                  .description(str(spec.get("description"), null))
                  .build());
        }
      }
      catalog = catalog.merge(SinkCatalog.of(graded));
    }
    // Sinks declared in the sinks section also feed the catalogue, so a finding on them is graded
    // even when the base only knows the label.
    List<SinkEntry> fromSinkRules = new ArrayList<SinkEntry>();
    for (Rule rule : rules) {
      if (rule.getKind() == RuleKind.SINK && rule.getMatcher().hasClass()) {
        fromSinkRules.add(
            SinkEntry.builder()
                .sinkKind(rule.getSinkKind() == null ? rule.getId() : rule.getSinkKind())
                .ruleId(rule.getId())
                .severity(Severity.parse(rule.getSeverity(), Severity.HIGH))
                .description(rule.getDescription())
                .build());
      }
    }
    if (!fromSinkRules.isEmpty()) {
      catalog = catalog.merge(SinkCatalog.of(fromSinkRules));
    }

    // A rule id must be unique across every section. Two entries with the same id in different
    // sections (typically a propagator also pasted under sanitizers) collapse silently in the
    // RuleSet's by-id map: the LAST one wins, so a [P0]->[R] propagator can quietly become a
    // sanitizer that clears the very mark it was meant to carry. Say so instead of guessing.
    Map<String, String> firstSection = new LinkedHashMap<String, String>();
    Map<String, String> duplicate = new LinkedHashMap<String, String>();
    for (String section : new String[] {"sources", "sinks", "propagators", "idor", "authorizers",
        "sanitizers"}) {
      for (Map<String, Object> map : asList(root.get(section))) {
        String id = str(map.get("id"), null);
        if (id == null) {
          continue;
        }
        String prior = firstSection.get(id);
        if (prior == null) {
          firstSection.put(id, section);
        } else if (!prior.equals(section) && !duplicate.containsKey(id)) {
          duplicate.put(id, prior + " vs " + section);
        }
      }
    }
    for (Map.Entry<String, String> e : duplicate.entrySet()) {
      warnings.add(
          "duplicate rule id '" + e.getKey() + "' in " + e.getValue()
              + "; the later section's definition wins, so the rule may not behave as intended");
    }

    return new Loaded(RuleSet.of(rules), catalog, SourceCatalog.of(sources), warnings);
  }

  private static SourceEntry parseSource(Map<String, Object> map) {
    String id = str(map.get("id"), null);
    if (id == null) {
      throw new IllegalArgumentException("missing id");
    }
    RuleMatcher matcher = parseMatcher(map);
    SourceEntry.Shape shape =
        "RETURN".equalsIgnoreCase(str(map.get("shape"), "ARGUMENT"))
            ? SourceEntry.Shape.RETURN
            : SourceEntry.Shape.ARGUMENT;
    return SourceEntry.builder()
        .id(id)
        .matcher(matcher)
        .shape(shape)
        .label(str(map.get("label"), null))
        .severity(Severity.parse(str(map.get("severity"), null), Severity.HIGH))
        .build();
  }

  private static Rule toSourceRule(SourceEntry entry) {
    return Rule.builder()
        .id(entry.getId())
        .kind(RuleKind.SOURCE)
        .matcher(entry.getMatcher())
        .sourceLabel(entry.getLabel())
        .severity(entry.getSeverity().name())
        .fromArgument(entry.getShape() == SourceEntry.Shape.ARGUMENT)
        .fromReturnValue(entry.getShape() == SourceEntry.Shape.RETURN)
        .build();
  }

  private static Rule parseSinkRule(Map<String, Object> map) {
    String id = str(map.get("id"), null);
    if (id == null) {
      throw new IllegalArgumentException("missing id");
    }
    RuleMatcher matcher = parseMatcher(map);
    return Rule.builder()
        .id(id)
        .kind(RuleKind.SINK)
        .matcher(matcher)
        .sinkKind(str(map.get("sinkKind"), id))
        .severity(str(map.get("severity"), "HIGH"))
        .description(str(map.get("description"), null))
        .arguments(parseArguments(map))
        .positions(parsePositions(map))
        .tags(parseTags(map.get("tags")))
        .untags(parseTags(map.get("untags")))
        .sensor("true".equalsIgnoreCase(str(map.get("sensor"), "false")))
        .callSite("true".equalsIgnoreCase(str(map.get("callSite"), "false")))
        .block("true".equalsIgnoreCase(str(map.get("block"), "false")))
        .build();
  }

  /**
   * A propagator rule: {@code positions} are the source slots, {@code targets} are where taint is
   * written. E.g. {@code positions: [P0], targets: [R]} carries argument 0's taint onto the return
   * value; {@code positions: [P1], targets: [R, P2]} also copies it into parameter 2's container.
   */
  private static Rule parsePropagatorRule(Map<String, Object> map) {
    String id = str(map.get("id"), null);
    if (id == null) {
      throw new IllegalArgumentException("missing id");
    }
    return Rule.builder()
        .id(id)
        .kind(RuleKind.PROPAGATOR)
        .matcher(parseMatcher(map))
        .description(str(map.get("description"), null))
        .positions(parsePositions(map))
        .targets(parsePositionsOfKey(map, "targets"))
        .build();
  }

  /**
   * An IDOR object-access rule or an AUTHORIZER rule: a class+method matcher and, for IDOR, the
   * positions that carry the object id (default: every argument that is a request parameter).
   */
  private static Rule parseObjectAccessRule(Map<String, Object> map, RuleKind kind) {
    String id = str(map.get("id"), null);
    if (id == null) {
      throw new IllegalArgumentException("missing id");
    }
    return Rule.builder()
        .id(id)
        .kind(kind)
        .matcher(parseMatcher(map))
        .description(str(map.get("description"), null))
        .positions(parsePositions(map))
        .build();
  }

  private static Rule parseSanitizerRule(Map<String, Object> map) {
    String id = str(map.get("id"), null);
    if (id == null) {
      throw new IllegalArgumentException("missing id");
    }
    return Rule.builder()
        .id(id)
        .kind(RuleKind.SANITIZER)
        .matcher(parseMatcher(map))
        .description(str(map.get("description"), null))
        .tag(str(map.get("tag"), null))
        .build();
  }

  /** Parses a {@code tags:}/{@code untags:} list of tag keys; unknown keys are skipped. */
  private static List<TaintTag> parseTags(Object raw) {
    List<TaintTag> out = new ArrayList<TaintTag>();
    if (raw instanceof List) {
      for (Object item : (List<Object>) raw) {
        if (item != null) {
          TaintTag tag = TaintTag.parse(String.valueOf(item));
          if (tag != null) {
            out.add(tag);
          }
        }
      }
    }
    return out;
  }

  private static RuleMatcher parseMatcher(Map<String, Object> map) {
    return RuleMatcher.builder()
        .className(str(map.get("className"), null))
        .classPattern(str(map.get("classPattern"), null))
        .superClass(str(map.get("superClass"), null))
        .interfaceClass(str(map.get("interfaceClass"), null))
        .classAnnotation(str(map.get("classAnnotation"), null))
        .methodName(str(map.get("methodName"), null))
        .methodPattern(str(map.get("methodPattern"), null))
        .methods(strList(map.get("methods")))
        .build();
  }

  /** A list of method names ({@code methods: [service, doFilter]}); empty when absent. */
  private static List<String> strList(Object raw) {
    if (!(raw instanceof List)) {
      return java.util.Collections.emptyList();
    }
    List<String> out = new ArrayList<String>();
    for (Object item : (List<Object>) raw) {
      if (item != null) {
        out.add(String.valueOf(item));
      }
    }
    return out;
  }

  private static String[] parseArguments(Map<String, Object> map) {
    Object raw = map.get("arguments");
    if (raw instanceof List) {
      List<Object> list = (List<Object>) raw;
      String[] out = new String[list.size()];
      for (int i = 0; i < list.size(); i++) {
        out[i] = String.valueOf(list.get(i));
      }
      return out;
    }
    return new String[0];
  }

  /**
   * Reads an optional {@code positions:} list ({@code O}, {@code R}, {@code P0}/{@code P1}/…) into
   * ordered {@link TaintPosition}s. A token that does not parse is skipped; one bad entry does not
   * reject the rule.
   */
  private static List<TaintPosition> parsePositions(Map<String, Object> map) {
    return parsePositionsOfKey(map, "positions");
  }

  private static List<TaintPosition> parsePositionsOfKey(Map<String, Object> map, String key) {
    Object raw = map.get(key);
    List<TaintPosition> out = new ArrayList<TaintPosition>();
    if (!(raw instanceof List)) {
      return out;
    }
    for (Object item : (List<Object>) raw) {
      if (item == null) {
        continue;
      }
      try {
        out.add(TaintPosition.parse(String.valueOf(item)));
      } catch (RuntimeException ignored) {
        // a bad position is skipped; the caller reports empty-vs-present via the rule's fields
      }
    }
    return out;
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> asList(Object raw) {
    List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
    if (raw instanceof List) {
      for (Object item : (List<Object>) raw) {
        if (item instanceof Map) {
          out.add((Map<String, Object>) item);
        }
      }
    }
    return out;
  }

  private static String str(Object value, String fallback) {
    if (value == null) {
      return fallback;
    }
    String text = String.valueOf(value);
    return text.isEmpty() ? fallback : text;
  }

  private static byte[] readFully(InputStream in) throws IOException {
    if (in == null) {
      return new byte[0];
    }
    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
    byte[] buffer = new byte[4096];
    int read;
    while ((read = in.read(buffer)) != -1) {
      out.write(buffer, 0, read);
    }
    in.close();
    return out.toByteArray();
  }

  /** Small shim so the code above reads without a java.util.Collections import collide. */
  private static final class Collections2 {
    static List<SourceEntry> emptyList() {
      return java.util.Collections.emptyList();
    }
  }
}
