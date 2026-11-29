package com.github.java.sec.openiast.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.ai.json.Json;
import com.github.java.sec.openiast.ai.json.JsonException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The dependency-free JSON reader the AI features use to read a model's structured reply. */
class JsonTest {

  @Test
  void itParsesNestedValues() throws Exception {
    Map<String, Object> root =
        Json.parseObject(
            "{\"verdict\":\"CONFIRMED\",\"confidence\":0.87,\"actionable\":true,"
                + "\"signals\":{\"kind\":\"SQL\"},\"items\":[1,2,3],\"note\":null}");
    assertEquals("CONFIRMED", Json.string(root, "verdict"));
    assertEquals(0.87, Json.number(root, "confidence", 0.0), 0.0001);
    assertTrue(Json.bool(root, "actionable", false));
    assertEquals("SQL", Json.string(Json.asObject(Json.get(root, "signals")), "kind"));
    List<Object> items = Json.asArray(Json.get(root, "items"));
    assertEquals(3, items.size());
    assertEquals(2, ((Number) items.get(1)).intValue());
    assertTrue(root.containsKey("note"));
  }

  @Test
  void itDecodesEscapesAndUnicode() throws Exception {
    Map<String, Object> root =
        Json.parseObject("{\"rationale\":\"line\\nquote \\\"x\\\" \\u4e2d\"}");
    assertEquals("line\nquote \"x\" 中", Json.string(root, "rationale"));
  }

  @Test
  void accessorsAreCaseInsensitiveAndTolerant() throws Exception {
    Map<String, Object> root =
        Json.parseObject("{\"Verdict\":\"suspicious\",\"Confidence\":\"0.6\"}");
    assertEquals("suspicious", Json.string(root, "verdict"));
    assertEquals(0.6, Json.number(root, "confidence", 0.0), 0.0001);
    assertFalse(Json.bool(root, "missing", false));
  }

  @Test
  void aFencedReplyIsStillReadable() throws Exception {
    Map<String, Object> root =
        Json.parseObjectLoose(
            "Here is the judgement:\n```json\n{\"verdict\":\"FALSE_POSITIVE\","
                + "\"rationale\":\"plain scalar\"}\n```\nDone.");
    assertEquals("FALSE_POSITIVE", Json.string(root, "verdict"));
    assertEquals("plain scalar", Json.string(root, "rationale"));
  }

  @Test
  void malformedInputIsRejected() {
    assertThrows(JsonException.class, () -> Json.parseObject("not json"));
    assertThrows(JsonException.class, () -> Json.parseObject("{\"a\":1,"));
    assertThrows(JsonException.class, () -> Json.parseObjectLoose("no object here"));
  }
}
