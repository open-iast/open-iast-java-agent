package com.github.java.sec.openiast.triage;

import com.github.cc11001100.weavergirl.api.plugin.PluginContext;
import com.github.cc11001100.weavergirl.api.plugin.WeaverPlugin;
import com.github.cc11001100.weavergirl.api.registry.InterceptorRegistry;
import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import com.github.java.sec.openiast.ai.llm.LlmClient;
import com.github.java.sec.openiast.common.RuleKind;
import com.github.java.sec.openiast.common.TriageRequest;
import com.github.java.sec.openiast.common.TriageResult;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * The triage plugin: a decision layer on top of the taint engine.
 *
 * <p>It subscribes to the engine's sink findings on the shared {@link TaintBridge} (the same
 * self-contained seam the collector uses), builds a {@link TriageRequest} for each, and hands it
 * to a background thread that runs {@link TriagePipeline} (LLM model with a heuristic fallback).
 * The request thread only enqueues — an LLM call never blocks a business request.
 *
 * <p>Output: {@code open-iast-triage.jsonl}, one line per finding with the model's verdict,
 * confidence, rationale and remediation. This is the product's judgement on top of the engine's
 * taint fact.
 *
 * <p>Configuration ({@code plugins.open-iast-triage.*}):
 * <ul>
 *   <li>{@code enabled} — load the plugin (default true)
 *   <li>{@code mode} — {@code heuristic} | {@code llm} | {@code auto} (default) — auto uses the
 *       LLM when its endpoint/key are set, else heuristic
 *   <li>{@code endpoint}, {@code apiKey}, {@code model}, {@code timeoutMs} — the LLM settings
 *   <li>{@code maxAttempts}, {@code retryBaseMs} — retry a transient provider failure
 *   <li>{@code cacheMax}, {@code cacheTtlMs} — dedupe repeated findings before calling the LLM
 *   <li>{@code triageFile} — the output path
 * </ul>
 */
public final class TriagePlugin implements WeaverPlugin, TaintBridge.SinkObserver {

  public static final String NAME = "open-iast-triage";

  private final BlockingQueue<Object[]> queue = new ArrayBlockingQueue<Object[]>(4096);
  private volatile TriagePipeline pipeline;
  private volatile boolean running;
  private Thread worker;
  private Writer writer;
  private final Object writeLock = new Object();

  @Override
  public String name() {
    return NAME;
  }

  @Override
  public boolean isEnabled(PluginContext context) {
    return context.getConfigBoolean("triage.enabled", true);
  }

  @Override
  public void init(PluginContext context) {
    if (!isEnabled(context)) {
      return;
    }
    try {
      String mode = context.getConfig("triage.mode", "auto");
      String endpoint = context.getConfig("triage.endpoint", "");
      String apiKey = context.getConfig("triage.apiKey", "");
      String model = context.getConfig("triage.model", "gpt-4o-mini");
      int timeout = context.getConfigInt("triage.timeoutMs", 8000);
      int cacheMax = context.getConfigInt("triage.cacheMax", 1024);
      long cacheTtlMs = context.getConfigInt("triage.cacheTtlMs", 600_000);
      int maxAttempts = context.getConfigInt("triage.maxAttempts", 3);
      long retryBaseMs = context.getConfigInt("triage.retryBaseMs", 200);
      TriageModel primary = null;
      if (!"heuristic".equalsIgnoreCase(mode)) {
        LlmTriageModel llm =
            LlmTriageModel.withCache(
                new LlmClient(
                    new LlmClient.Config(
                        endpoint, apiKey, model, timeout, maxAttempts, retryBaseMs)),
                cacheMax,
                cacheTtlMs);
        if (llm.available()) {
          primary = llm;
        } else if ("llm".equalsIgnoreCase(mode)) {
          context.getLogger().warn("triage.mode=llm but endpoint/apiKey not set; using heuristic");
        }
      }
      this.pipeline = new TriagePipeline(primary);
      String path = context.getConfig("triageFile", "open-iast-triage.jsonl");
      writer =
          new BufferedWriter(
              new OutputStreamWriter(new FileOutputStream(new File(path), true), "UTF-8"));
      TaintBridge.addObserver(this);
      running = true;
      worker = new Thread(this::drainLoop, "open-iast-triage");
      worker.setDaemon(true);
      worker.start();
      context.getLogger().info("triage: mode=" + mode + " primary="
          + (primary == null ? "heuristic" : primary.name()) + " file=" + path);
    } catch (Exception e) {
      running = false;
      context.getLogger().error("triage failed to start", e);
    }
  }

  @Override
  public void onFinding(String sourceLabel, String sinkKind, String argument, int start, int end) {
    if (!running || pipeline == null) {
      return;
    }
    try {
      // Only JDK types cross this boundary: onFinding is invoked from the base's bootstrap-shared
      // TaintBridge, where the product's classes (common/TriageRequest) are not resolvable. Build
      // the product object later, on the drain thread, which runs under the plugin's loader.
      queue.offer(new Object[] {sourceLabel, sinkKind, argument, Integer.valueOf(start), Integer.valueOf(end)});
    } catch (Throwable ignored) {
      // a triage enqueue must never fail the sink hook
    }
  }

  private TriageRequest buildRequest(Object[] raw) {
    try {
      String sink = (String) raw[1];
      // The IDOR engine emits on the "idor" sink label; carry that as the IDOR kind so the
      // heuristic model treats it as a missing-check finding, not a value-shape injection.
      RuleKind kind = "idor".equals(sink) ? RuleKind.IDOR : RuleKind.SINK;
      return TriageRequest.builder()
          .ruleId(sink)
          .kind(kind)
          .sinkKind(sink)
          .source((String) raw[0])
          .argument((String) raw[2])
          .slice(((Integer) raw[3]).intValue(), ((Integer) raw[4]).intValue())
          .build();
    } catch (Throwable e) {
      System.err.println("[triage] build request failed: " + e);
      return null;
    }
  }

  private void drainLoop() {
    while (running) {
      try {
        Object[] raw = queue.poll(1, TimeUnit.SECONDS);
        if (raw == null) {
          continue;
        }
        TriageRequest request = buildRequest(raw);
        if (request == null) {
          continue;
        }
        TriageResult result = pipeline.evaluate(request);
        write(request, result);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return;
      } catch (Throwable ignored) {
        // a single bad finding must not stop the drain thread
      }
    }
  }

  private void write(TriageRequest request, TriageResult result) {
    synchronized (writeLock) {
      if (writer == null) {
        return;
      }
      try {
        writer.write("{\"finding\":");
        writer.write(findingJson(request));
        writer.write(",\"triage\":");
        writer.write(result.toJson());
        writer.write('}');
        writer.write('\n');
        writer.flush();
      } catch (Exception ignored) {
        // a broken file must not stop the drain thread
      }
    }
  }

  private static String findingJson(TriageRequest r) {
    StringBuilder out = new StringBuilder(256);
    out.append('{');
    out.append("\"ruleId\":").append(q(r.getRuleId())).append(',');
    out.append("\"sink\":").append(q(r.getSinkKind())).append(',');
    out.append("\"source\":").append(q(r.getSource())).append(',');
    out.append("\"argument\":").append(q(r.getArgument())).append(',');
    out.append("\"start\":").append(r.getStart()).append(',');
    out.append("\"end\":").append(r.getEnd());
    out.append('}');
    return out.toString();
  }

  private static String q(String s) {
    if (s == null) {
      return "null";
    }
    StringBuilder out = new StringBuilder("\"");
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"': out.append("\\\""); break;
        case '\\': out.append("\\\\"); break;
        case '\n': out.append("\\n"); break;
        case '\r': out.append("\\r"); break;
        case '\t': out.append("\\t"); break;
        default:
          if (c < 0x20) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
      }
    }
    return out.append('"').toString();
  }

  @Override
  public void registerInterceptors(InterceptorRegistry registry) {
    // A consumer plugin: it observes findings, it does not weave.
  }

  @Override
  public void destroy() {
    running = false;
    try {
      TaintBridge.removeObserver(this);
    } catch (Throwable ignored) {
      // best effort
    }
    if (worker != null) {
      worker.interrupt();
      worker = null;
    }
    synchronized (writeLock) {
      if (writer != null) {
        try {
          writer.flush();
          writer.close();
        } catch (Exception ignored) {
          // closing a broken writer
        }
        writer = null;
      }
    }
  }
}
