package com.github.java.sec.openiast.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.DecisionEngine;
import com.github.java.sec.openiast.ai.decision.DecisionException;
import com.github.java.sec.openiast.ai.decision.DecisionPipeline;
import com.github.java.sec.openiast.ai.decision.SignalRuleEngine;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The generic decision engine: signal rules score a subject, and the pipeline falls back. */
class DecisionEngineTest {

  private static Subject subject(String payload) {
    return Subject.builder()
        .id("s1")
        .category("sqlish")
        .description("a value at a sink")
        .payload(payload)
        .build();
  }

  private static SignalRuleEngine engine() {
    List<SignalRuleEngine.SignalRule> rules = new ArrayList<SignalRuleEngine.SignalRule>();
    // "payload looks dangerous" +0.4
    rules.add(
        new SignalRuleEngine.SignalRule() {
          @Override
          public double weight(Subject s) {
            return s.getPayload() != null && s.getPayload().contains("' OR") ? 0.4 : 0;
          }

          @Override
          public String reason(Subject s) {
            return "carries a payload";
          }
        });
    // "plain scalar" -0.3
    rules.add(
        new SignalRuleEngine.SignalRule() {
          @Override
          public double weight(Subject s) {
            return s.getPayload() != null && s.getPayload().matches("\\d+") ? -0.3 : 0;
          }

          @Override
          public String reason(Subject s) {
            return "plain scalar";
          }
        });
    return new SignalRuleEngine("sig", 0.5, 0.75, 0.45, rules);
  }

  @Test
  void aDangerousPayloadIsConfirmed() {
    Decision d = engine().evaluate(subject("' OR 1=1 --"));
    assertEquals(Verdict.CONFIRMED, d.getVerdict());
    assertTrue(d.getConfidence() >= 0.75);
    assertTrue(d.getRationale().contains("payload"));
  }

  @Test
  void aPlainScalarIsFalsePositive() {
    Decision d = engine().evaluate(subject("123"));
    assertEquals(Verdict.FALSE_POSITIVE, d.getVerdict());
    assertFalse(d.isActionable());
  }

  @Test
  void thePipelineFallsBackWhenTheFirstEngineThrows() throws Exception {
    DecisionEngine broken =
        new DecisionEngine() {
          @Override
          public String name() {
            return "broken";
          }

          @Override
          public boolean available() {
            return true;
          }

          @Override
          public Decision evaluate(Subject s) throws DecisionException {
            throw new DecisionException("boom");
          }
        };
    Decision d = new DecisionPipeline(Arrays.asList(broken, engine())).evaluate(subject("' OR 1=1"));
    assertEquals(Verdict.CONFIRMED, d.getVerdict());
    assertEquals("sig", d.getEngine());
  }
}
