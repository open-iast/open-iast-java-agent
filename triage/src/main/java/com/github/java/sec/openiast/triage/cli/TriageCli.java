package com.github.java.sec.openiast.triage.cli;

import com.github.java.sec.openiast.ai.json.Json;
import com.github.java.sec.openiast.ai.json.JsonException;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import com.github.java.sec.openiast.triage.HeuristicTriageModel;
import com.github.java.sec.openiast.triage.LlmTriageModel;
import com.github.java.sec.openiast.triage.TriageModel;
import com.github.java.sec.openiast.triage.TriagePipeline;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.Charset;
import java.util.Map;

/**
 * Offline triage: judge an already-written findings JSONL (the collector's output) without an
 * agent in the request path. Useful to re-judge a scan later with a language model, or to triage a
 * findings file on a different machine.
 *
 * <p>It is a second consumer of the AI module (the live plugin is the first): the JSONL is read
 * with {@code ai/json/Json}, and llm mode uses {@code ai/llm/LlmClient} behind the same
 * {@link TriagePipeline} fallback.
 *
 * <p>Usage:
 * <pre>
 *   java -cp triage/target/open-iast-triage-1.0-SNAPSHOT.jar \
 *        com.github.java.sec.openiast.triage.cli.TriageCli \
 *        --findings=target/open-iast-findings.jsonl \
 *        --out=target/open-iast-triage.jsonl \
 *        [--mode=auto|heuristic|llm] [--endpoint=...] [--api-key=...] [--model=...]
 * </pre>
 *
 * <p>Every argument is {@code --key=value}; unknown keys are reported and ignored. The default
 * mode is {@code auto}: llm when an endpoint and key are given, heuristic otherwise.
 */
public final class TriageCli {

  private TriageCli() {
  }

  public static void main(String[] args) {
    try {
      int judged = run(args);
      System.err.println("[triage-cli] judged " + judged + " finding(s)");
    } catch (IllegalArgumentException e) {
      System.err.println("[triage-cli] " + e.getMessage());
      System.err.println(USAGE);
      System.exit(2);
    } catch (Exception e) {
      System.err.println("[triage-cli] failed: " + e.getMessage());
      System.exit(1);
    }
  }

  static final String USAGE =
      "usage: TriageCli --findings=<path> [--out=<path>] [--mode=auto|heuristic|llm]\n"
          + "                 [--endpoint=<url>] [--api-key=<key>] [--model=<name>]\n"
          + "                 [--timeout-ms=8000] [--max-attempts=3] [--retry-base-ms=200]\n"
          + "                 [--cache-max=1024] [--cache-ttl-ms=600000]";

  /** Run with parsed options; returns how many findings were judged. */
  public static int run(String[] args) throws Exception {
    Options o = Options.parse(args);
    if (o.findings == null) {
      throw new IllegalArgumentException("--findings is required");
    }
    if (o.out == null) {
      o.out = o.findings + ".triage.jsonl";
    }
    TriagePipeline pipeline = pipeline(o);

    Charset utf8 = Charset.forName("UTF-8");
    int judged = 0;
    try (BufferedReader reader =
            new BufferedReader(new InputStreamReader(new FileInputStream(o.findings), utf8));
        Writer writer =
            new BufferedWriter(new OutputStreamWriter(new FileOutputStream(o.out, false), utf8))) {
      String line;
      while ((line = reader.readLine()) != null) {
        line = line.trim();
        if (line.isEmpty()) {
          continue;
        }
        TriageRequest request;
        try {
          request = toRequest(line);
        } catch (JsonException e) {
          System.err.println("[triage-cli] skipping a line that is not a finding: " + e.getMessage());
          continue;
        }
        TriageResult result = pipeline.evaluate(request);
        writer.write("{\"finding\":");
        writer.write(line);
        writer.write(",\"triage\":");
        writer.write(result.toJson());
        writer.write("}\n");
        judged++;
      }
    }
    return judged;
  }

  private static TriagePipeline pipeline(Options o) {
    String mode = o.mode == null ? "auto" : o.mode;
    boolean wantLlm = "llm".equalsIgnoreCase(mode)
        || ("auto".equalsIgnoreCase(mode) && o.endpoint != null && o.apiKey != null);
    if (!wantLlm) {
      return new TriagePipeline(null);
    }
    LlmTriageModel model =
        LlmTriageModel.withCache(
            new LlmClient(
                new LlmClient.Config(
                    o.endpoint, o.apiKey, o.model, o.timeoutMs, o.maxAttempts, o.retryBaseMs)),
            o.cacheMax,
            o.cacheTtlMs);
    if (!model.available() && "llm".equalsIgnoreCase(mode)) {
      System.err.println("[triage-cli] mode=llm but endpoint/api-key missing; using heuristic");
    }
    return new TriagePipeline(model.available() ? model : null);
  }

  /** A collector finding line -> the triage request shape. */
  public static TriageRequest toRequest(String line) throws JsonException {
    Map<String, Object> f = Json.parseObjectLoose(line);
    String sink = Json.string(f, "sink");
    RuleKind kind = "idor".equals(sink) ? RuleKind.IDOR : RuleKind.SINK;
    return TriageRequest.builder()
        .ruleId(Json.string(f, "ruleId"))
        .kind(kind)
        .sinkKind(sink)
        .source(Json.string(f, "source"))
        .argument(Json.string(f, "argument"))
        .slice((int) Json.number(f, "start", 0), (int) Json.number(f, "end", 0))
        .callSite(
            Json.string(f, "className"),
            Json.string(f, "methodName"),
            (int) Json.number(f, "line", -1))
        .description(Json.string(f, "ruleId"))
        .build();
  }

  /** A tiny option bag: {@code --key=value}; missing optional values keep their defaults. */
  static final class Options {
    String findings;
    String out;
    String mode;
    String endpoint;
    String apiKey;
    String model = "gpt-4o-mini";
    int timeoutMs = 8000;
    int maxAttempts = 3;
    long retryBaseMs = 200;
    int cacheMax = 1024;
    long cacheTtlMs = 600_000;

    static Options parse(String[] args) {
      Options o = new Options();
      for (String arg : args) {
        if (arg == null || !arg.startsWith("--")) {
          continue;
        }
        String body = arg.substring(2);
        int eq = body.indexOf('=');
        String key = eq < 0 ? body : body.substring(0, eq);
        String value = eq < 0 ? null : body.substring(eq + 1);
        if ("findings".equals(key)) {
          o.findings = value;
        } else if ("out".equals(key)) {
          o.out = value;
        } else if ("mode".equals(key)) {
          o.mode = value;
        } else if ("endpoint".equals(key)) {
          o.endpoint = value;
        } else if ("api-key".equals(key)) {
          o.apiKey = value;
        } else if ("model".equals(key)) {
          o.model = value;
        } else if ("timeout-ms".equals(key)) {
          o.timeoutMs = parseInt(value, o.timeoutMs);
        } else if ("max-attempts".equals(key)) {
          o.maxAttempts = parseInt(value, o.maxAttempts);
        } else if ("retry-base-ms".equals(key)) {
          o.retryBaseMs = parseInt(value, (int) o.retryBaseMs);
        } else if ("cache-max".equals(key)) {
          o.cacheMax = parseInt(value, o.cacheMax);
        } else if ("cache-ttl-ms".equals(key)) {
          o.cacheTtlMs = parseInt(value, (int) o.cacheTtlMs);
        } else if (!"help".equals(key)) {
          System.err.println("[triage-cli] ignoring unknown option --" + key);
        }
      }
      return o;
    }

    private static int parseInt(String value, int fallback) {
      try {
        return Integer.parseInt(value.trim());
      } catch (RuntimeException e) {
        return fallback;
      }
    }
  }
}
