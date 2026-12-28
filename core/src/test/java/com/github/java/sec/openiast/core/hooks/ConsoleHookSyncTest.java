package com.github.java.sec.openiast.core.hooks;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The console's answer and its application: parse, compare versions, skip unknown advice. */
class ConsoleHookSyncTest {

  @Test
  void parsesTheConsoleAnswer() throws Exception {
    String json = "{\"version\":7,\"rules\":[{\"id\":1,\"name\":\"findUser\",\"kind\":\"METHOD\","
        + "\"pointcut\":\"execution(* com.example.Database.findUser(..))\","
        + "\"adviceMode\":\"iast-sink\",\"attributes\":\"{\\\"sinkKind\\\":\\\"sql\\\"}\","
        + "\"enabled\":true,\"version\":7}]}";
    ConsoleHookClient.Fetch fetch = ConsoleHookClient.parse(json);
    assertEquals(7, fetch.version());
    assertEquals(1, fetch.rules().size());
    HookRule rule = fetch.rules().get(0);
    assertEquals(1L, rule.id());
    assertEquals("METHOD", rule.kind());
    assertEquals("execution(* com.example.Database.findUser(..))", rule.pointcut());
    assertTrue(rule.enabled());
  }

  @Test
  void malformedAnswersAreRefusedNotApplied() {
    for (String bad : new String[] {"", "not json", "{\"version\":\"x\"}", "{\"version\":1,\"rules\":3}"}) {
      boolean threw = false;
      try {
        ConsoleHookClient.parse(bad);
      } catch (Exception expected) {
        threw = true;
      }
      assertTrue(threw, "a malformed answer must throw, got: " + bad);
    }
  }

  @Test
  void theAttributesJsonIsReadableByTheFactory() throws Exception {
    Object parsed = ConsoleHookClient.parseJson("{\"ruleId\":\"sql-injection\",\"sinkKind\":\"sql\"}");
    assertNotNull(parsed);
    assertNull(ConsoleHookClient.parseJson("null"));
  }
}
