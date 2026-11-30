package com.github.java.sec.openiast.triage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import org.junit.jupiter.api.Test;

/** The heuristic model judges the content-check sink kinds (path, redirect, SSRF) too. */
class HeuristicSinkKindsTest {

  private final HeuristicTriageModel model = new HeuristicTriageModel();

  private static TriageRequest finding(String sinkKind, String value) {
    return TriageRequest.builder()
        .ruleId(sinkKind)
        .kind(RuleKind.SINK)
        .sinkKind(sinkKind)
        .source("http.parameter:v")
        .argument(value)
        .slice(0, value.length())
        .build();
  }

  @Test
  void aSqlPayloadAtSqlIsConfirmed() {
    TriageResult r = model.evaluate(finding("sql", "SELECT * FROM users WHERE name = '1' OR '1'='1'"));
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertTrue(r.getConfidence() >= 0.9);
    assertTrue(r.getRationale().contains("sql"));
  }

  @Test
  void aBenignCommandArgumentIsFalsePositive() {
    TriageResult r = model.evaluate(finding("command-execution", "id"));
    assertEquals(TriageResult.Verdict.FALSE_POSITIVE, r.getVerdict());
  }

  @Test
  void aTraversalPathIsConfirmed() {
    TriageResult r = model.evaluate(finding("path-traversal", "../../../../etc/passwd"));
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertTrue(r.getRationale().toLowerCase().contains("path"));
  }

  @Test
  void anAbsoluteRedirectIsConfirmed() {
    TriageResult r = model.evaluate(finding("redirect", "https://evil.example"));
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
  }

  @Test
  void anAnInternalSsrUrlIsConfirmed() {
    TriageResult r = model.evaluate(finding("ssrf", "http://169.254.169.254/latest/meta-data"));
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
  }

  @Test
  void anIdorFindingCarriesTheMissingCheckSignal() {
    // The plugin marks IDOR findings with kind=IDOR (not sink=idor): that is the signal the
    // heuristic keys on for "request id reached an object access with no authorisation".
    TriageRequest idor =
        TriageRequest.builder()
            .ruleId("idor")
            .kind(RuleKind.IDOR)
            .sinkKind("idor")
            .source("http.parameter:id")
            .argument("com.x.Dao#findById:7")
            .slice(0, 22)
            .build();
    TriageResult r = model.evaluate(idor);
    assertEquals(TriageResult.Verdict.CONFIRMED, r.getVerdict());
    assertTrue(r.getConfidence() >= 0.9);
    assertTrue(r.getRationale().toLowerCase().contains("authorization"));
  }
}
