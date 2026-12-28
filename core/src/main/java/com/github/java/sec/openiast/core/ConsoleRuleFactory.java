package com.github.java.sec.openiast.core;

import com.github.java.sec.openiast.common.Rule;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.RuleMatcher;
import com.github.java.sec.openiast.common.Severity;
import com.github.java.sec.openiast.common.TaintPosition;
import java.util.List;
import java.util.Map;

/**
 * Builds the product's grading rule from a console cut-point's attributes.
 *
 * <p>The console owns the <em>where</em> (the base's pointcut expression, which the base parses
 * and weaves) and the product owns the <em>what</em> (rule id, sink kind, severity, labels,
 * positions). This factory reads the {@code what} half out of the rule's free-form JSON so a
 * hook edited in the UI becomes the same {@link Rule} a YAML pack would have produced — one
 * grading path, two editors.
 *
 * <p>Attribute keys a rule may carry: {@code ruleId}, {@code sinkKind}, {@code severity},
 * {@code label} (the source label), {@code tag} (a sanitizer's tag), {@code positions} (a list of
 * {@code "0"}, {@code "R"}, {@code "O"}, {@code "P1"}, …), {@code description}.
 *
 * @since 0.1.0
 */
final class ConsoleRuleFactory {

  private ConsoleRuleFactory() {}

  static Rule rule(String id, RuleKind kind, String name, Map<String, Object> attrs) {
    Rule.Builder builder = Rule.builder()
        .id(id)
        .kind(kind)
        .enabled(true)
        .description(text(attrs.get("description"), name));

    // A console rule's grading half: the rule id the console shows and the severity it grades at.
    // The product's Rule has no separate ruleId field; the rule's own id IS the grading id here.
    String severity = text(attrs.get("severity"), null);
    if (severity != null) {
      builder.severity(Severity.parse(severity, Severity.MEDIUM).name());
    }
    String sinkKind = text(attrs.get("sinkKind"), null);
    if (sinkKind != null) {
      builder.sinkKind(sinkKind);
    }
    String label = text(attrs.get("label"), null);
    if (label != null) {
      builder.sourceLabel(label);
    }
    String tag = text(attrs.get("tag"), null);
    if (tag != null) {
      builder.tag(tag);
    }
    if (attrs.get("positions") instanceof List) {
      Account account = new Account();
      for (Object p : (List<?>) attrs.get("positions")) {
        TaintPosition position = TaintPosition.parse(String.valueOf(p));
        if (position != null) {
          account.positions.add(position);
        }
      }
      builder.positions(account.positions);
    }
    // The matcher is the console's pointcut: the base parses it, so the product does not need one,
    // but grading reads the rule's kind; an empty matcher is the honest value.
    builder.matcher(RuleMatcher.builder().build());
    return builder.build();
  }

  private static final class Account {
    final List<TaintPosition> positions = new java.util.ArrayList<TaintPosition>();
  }

  private static String text(Object value, String fallback) {
    return value == null ? fallback : value.toString();
  }
}
