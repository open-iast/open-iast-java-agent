package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** The position language (O/R/P<n>) and how a rule resolves its positions from YAML. */
class TaintPositionTest {

  @Test
  void parsesTheThreeKinds() {
    assertEquals(TaintPosition.OBJECT, TaintPosition.parse("O").value());
    assertTrue(TaintPosition.parse("O").isObject());
    assertEquals(TaintPosition.RETURN, TaintPosition.parse("R").value());
    assertTrue(TaintPosition.parse("R").isReturn());
    TaintPosition second = TaintPosition.parse("P2");
    assertTrue(second.isParameter());
    assertEquals(2, second.getParameterIndex());
  }

  @Test
  void aBareIntegerIsAZeroBasedParameter() {
    // The legacy arguments: [1] form maps straight onto parameter(1).
    TaintPosition position = TaintPosition.parse("1");
    assertTrue(position.isParameter());
    assertEquals(1, position.getParameterIndex());
  }

  @Test
  void parsesACommaList() {
    List<TaintPosition> positions = TaintPosition.parseList("[P0, R]");
    assertEquals(2, positions.size());
    assertEquals(0, positions.get(0).getParameterIndex());
    assertTrue(positions.get(1).isReturn());
  }

  @Test
  void rejectionsAreLoud() {
    org.junit.jupiter.api.Assertions.assertThrows(
        IllegalArgumentException.class, () -> TaintPosition.parse("Q9"));
    org.junit.jupiter.api.Assertions.assertThrows(
        IllegalArgumentException.class, () -> TaintPosition.parameter(-1));
  }

  @Test
  void aRuleResolvesItsPositionsFromArgumentsOrPositions() {
    // positions: explicit list wins.
    Rule withPositions =
        Rule.builder()
            .id("p")
            .kind(RuleKind.SINK)
            .positions(TaintPosition.returnValue(), TaintPosition.parameter(2))
            .build();
    assertEquals(2, withPositions.getPositions().size());
    assertTrue(withPositions.getPositions().get(0).isReturn());
    assertEquals(2, withPositions.getPositions().get(1).getParameterIndex());

    // arguments: mapped onto parameters.
    Rule withArgs =
        Rule.builder().id("a").kind(RuleKind.SINK).arguments("0", "3").build();
    assertEquals(2, withArgs.getPositions().size());
    assertEquals(0, withArgs.getPositions().get(0).getParameterIndex());
    assertEquals(3, withArgs.getPositions().get(1).getParameterIndex());

    // fromReturnValue fallback.
    Rule withReturn = Rule.builder().id("r").kind(RuleKind.SOURCE).fromReturnValue(true).build();
    assertEquals(1, withReturn.getPositions().size());
    assertTrue(withReturn.getPositions().get(0).isReturn());
    assertFalse(withReturn.getPositions().get(0).isParameter());
  }
}
