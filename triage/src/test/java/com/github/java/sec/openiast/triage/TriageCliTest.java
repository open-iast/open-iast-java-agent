package com.github.java.sec.openiast.triage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.ai.json.Json;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.triage.cli.TriageCli;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Offline triage over a collector findings file, through the generic AI module's JSON reader. */
class TriageCliTest {

  @Test
  void itJudgesACollectorFindingFile() throws Exception {
    Path dir = Files.createTempDirectory("triage-cli");
    Path findings = dir.resolve("findings.jsonl");
    Path out = dir.resolve("triage.jsonl");
    Files.write(
        findings,
        ("{\"ruleId\":\"sql-injection\",\"sink\":\"sql\",\"source\":\"http.parameter:q\","
                + "\"argument\":\"SELECT id FROM users WHERE name = '1' OR '1'='1'\","
                + "\"start\":41,\"end\":53,\"className\":\"com.x.Dao\",\"methodName\":\"find\","
                + "\"line\":37}\n"
                + "{\"ruleId\":\"command-execution\",\"sink\":\"command-execution\","
                + "\"source\":\"http.parameter:cmd\",\"argument\":\"id\",\"start\":0,\"end\":2,"
                + "\"className\":\"com.x.Cmd\",\"methodName\":\"run\",\"line\":9}\n")
            .getBytes(StandardCharsets.UTF_8));

    int judged = TriageCli.run(new String[] {"--findings=" + findings, "--out=" + out});
    assertEquals(2, judged);

    List<String> lines = Files.readAllLines(out, StandardCharsets.UTF_8);
    assertEquals(2, lines.size());
    Map<String, Object> first = Json.parseObject(lines.get(0));
    assertEquals("CONFIRMED", Json.string(Json.asObject(Json.get(first, "triage")), "verdict"));
    Map<String, Object> second = Json.parseObject(lines.get(1));
    assertEquals(
        "FALSE_POSITIVE", Json.string(Json.asObject(Json.get(second, "triage")), "verdict"));
  }

  @Test
  void aFindingLineMapsToTheTriageRequestShape() throws Exception {
    TriageRequest r =
        TriageCli.toRequest(
            "{\"ruleId\":\"idor\",\"sink\":\"idor\",\"source\":\"http.parameter:id\","
                + "\"argument\":\"com.x.Dao#findById:7\",\"start\":0,\"end\":20,"
                + "\"className\":\"com.x.Dao\",\"methodName\":\"findById\",\"line\":15}");
    assertEquals("idor", r.getRuleId());
    assertEquals(RuleKind.IDOR, r.getKind());
    assertEquals("com.x.Dao", r.getClassName());
    assertEquals("findById", r.getMethodName());
    assertEquals(15, r.getLineNumber());
  }

  @Test
  void itSkipsLinesThatAreNotFindings() throws Exception {
    Path dir = Files.createTempDirectory("triage-cli-bad");
    Path findings = dir.resolve("findings.jsonl");
    Path out = dir.resolve("out.jsonl");
    Files.write(findings, "not a finding\n".getBytes(StandardCharsets.UTF_8));
    assertEquals(0, TriageCli.run(new String[] {"--findings=" + findings, "--out=" + out}));
    assertTrue(Files.readAllLines(out, StandardCharsets.UTF_8).isEmpty());
  }
}
