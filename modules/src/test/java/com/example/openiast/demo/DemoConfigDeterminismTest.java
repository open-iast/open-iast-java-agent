package com.example.openiast.demo;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The demo's agent configuration must pin sampling off, and stay pinnable.
 *
 * <p>The base's adaptive sampling raises the sample rate under load
 * ({@code weaver-girl-core}'s {@code SamplingMonitor}), so a hook-heavy request is intercepted on
 * one run and skipped on the next. Every assertion in this repository's bench and end-to-end
 * scripts is about the engine's capability, not about how busy the machine was: with sampling on,
 * "no finding" is indistinguishable from "the hook did not run this time", and a run that passes
 * locally flips in CI (documented in {@code docs/taint-engine.md} §三·一).
 *
 * <p>The pin is a <b>top-level</b> scalar on purpose. The base's YAML loader keeps exactly the
 * zero-indent {@code key: value} lines as plugin options — an indented key belongs to some
 * nested block and is silently dropped, so a well-meant pin two spaces to the right would read as
 * a pin and do nothing. This test therefore checks the placement, not just the presence.
 */
class DemoConfigDeterminismTest {

  private static File demoConfig() {
    // Surefire runs with the module root as the working directory; the template lives in main
    // resources because run-demo.sh copies it out to modules/target/ with DEMO_ROOT substituted.
    return new File("src/main/resources/weaver-demo.yml");
  }

  private static List<String> lines() throws IOException {
    File file = demoConfig();
    assertTrue(file.isFile(), "the demo's agent configuration is missing: " + file.getAbsolutePath());
    return Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
  }

  @Test
  void samplingIsPinnedOffAtTheTopLevel() throws IOException {
    List<String> lines = lines();
    int pinnedAt = -1;
    for (int i = 0; i < lines.size(); i++) {
      String line = lines.get(i);
      // The base's text walk: only a zero-indent line becomes a plugin option.
      if (line.startsWith("adaptiveSampling")) {
        pinnedAt = i;
        assertTrue(
            line.replace(" ", "").matches("adaptiveSampling:(false|\\\"false\\\"|'false')"),
            "the demo must pin sampling off explicitly, not leave it to the base's default: " + line);
      } else {
        assertFalse(
            line.trim().startsWith("adaptiveSampling"),
            "an indented adaptiveSampling is dropped by the base's YAML loader and pins nothing: "
                + line);
      }
    }
    assertTrue(
        pinnedAt >= 0,
        "weaver-demo.yml has no top-level adaptiveSampling: false; the bench's same request would "
            + "report on one run and not the next");
    assertTrue(
        explainsWhy(lines, pinnedAt),
        "the pin carries a comment saying why (adaptive sampling makes the same request flip), so "
            + "nobody removes it as noise");
  }

  /** A comment within the five lines above the pin says what it is for. */
  private static boolean explainsWhy(List<String> lines, int pinnedAt) {
    List<String> comment = new ArrayList<String>();
    for (int i = Math.max(0, pinnedAt - 5); i < pinnedAt; i++) {
      String line = lines.get(i).trim();
      if (line.startsWith("#")) {
        comment.add(line.toLowerCase(java.util.Locale.ROOT));
      }
    }
    String text = String.join(" ", comment);
    return text.contains("sampling") && (text.contains("load") || text.contains("same request"));
  }
}
