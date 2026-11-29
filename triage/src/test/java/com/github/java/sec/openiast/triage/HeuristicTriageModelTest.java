package com.github.java.sec.openiast.triage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import org.junit.jupiter.api.Test;

/**
 * The heuristic decision model: an exploit payload in a SQL sink is CONFIRMED, a plain scalar is
 * a false positive, and IDOR (a missing check) stays confirmed regardless of value shape.
 */
class HeuristicTriageModelTest {

  private final HeuristicTriageModel model = new HeuristicTriageModel();

  private static TriageRequest sql(String value) {
    return TriageRequest.builder()
        .ruleId("sql-injection")
        .kind(RuleKind.SINK)
        .sinkKind("sql")
        .source("http.parameter:q")
        .argument(value)
        .slice(0, value.length())
        .callSite("com.x.Dao", "query", 10)
        .build();
  }

  @Test
  void aSqlPayloadIsConfirmed() {
    TriageResult r = model.evaluate(sql("' OR 1=1 --"));
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertTrue(r.getConfidence() >= 0.75);
    assertTrue(r.isExploitable());
    assertTrue(r.getRationale().contains("sql payload"), r.getRationale());
    assertTrue(r.getRemediation().toLowerCase().contains("parameter"));
  }

  @Test
  void aPlainScalarInSqlIsFalsePositive() {
    TriageResult r = model.evaluate(sql("12345"));
    assertEquals(TriageResult.Verdict.FALSE_POSITIVE, r.getVerdict());
    assertFalse(r.isExploitable());
    assertTrue(r.getConfidence() <= 0.45, "confidence " + r.getConfidence());
  }

  @Test
  void idorIsConfirmedRegardlessOfValueShape() {
    TriageRequest idor =
        TriageRequest.builder()
            .ruleId("order-access")
            .kind(RuleKind.IDOR)
            .sinkKind("idor")
            .source("http.parameter:id")
            .argument("7")
            .slice(0, 1)
            .callSite("com.x.OrderDao", "findById", 3)
            .build();
    TriageResult r = model.evaluate(idor);
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertTrue(r.getRemediation().toLowerCase().contains("authoris")
        || r.getRemediation().toLowerCase().contains("authoriz"));
  }

  @Test
  void anXssPayloadAtTheXssSinkIsConfirmed() {
    TriageRequest xss =
        TriageRequest.builder()
            .ruleId("xss")
            .kind(RuleKind.SINK)
            .sinkKind("xss")
            .source("http.parameter:name")
            .argument("<script>alert(1)</script>")
            .slice(0, 26)
            .callSite("com.x.View", "write", 5)
            .build();
    assertEquals(TriageResult.Verdict.CONFIRMED, model.evaluate(xss).getVerdict());
  }
}
