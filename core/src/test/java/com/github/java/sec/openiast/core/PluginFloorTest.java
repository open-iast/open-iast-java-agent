package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * The product jars state the base release they need in {@code plugin.minimumAgentVersion}, and the
 * loader trusts that line: {@code PluginCompatibilityChecker} refuses a plugin whose floor is
 * <em>newer</em> than the running agent and accepts one whose floor is too low. So a floor that is
 * too low has no symptom until a woven call reaches a symbol the older base never had — the
 * {@code NoSuchMethodError} this repository keeps meeting (CLAUDE.md, classloader rules).
 *
 * <p>The floor is derived, not typed: it is the newest published base whose checked-in ledger
 * ({@code core/src/test/resources/base-api/<tag>-published.txt}) carries every base symbol this
 * product's sources use. This test runs {@code scripts/ci/base-api.sh required} — the same source
 * scan the api gate derives its requirement from — and compares its answer with the three
 * properties files. Adding a symbol from a newer base, or adding a release ledger without
 * adopting it, reds the build here before a release ships a jar that claims a base it was never
 * proven on.
 *
 * <p>It reads the ledgers directly rather than asking {@code base-api.sh check} for an api jar to
 * compare against: that needs a downloadable jar on this machine, while the property under test
 * is answerable from the checked-in ledgers alone.
 */
class PluginFloorTest {

  private static final String RES = "core/src/test/resources/base-api";

  private static final String[] PROPERTIES = {
    "agent/src/main/resources/META-INF/weaver-girl-plugin.properties",
    "collector/src/main/resources/META-INF/weaver-girl-plugin.properties",
    "triage/src/main/resources/META-INF/weaver-girl-plugin.properties",
  };

  @Test
  void everyProductJarDeclaresTheFloorItsSourcesActuallyNeed() throws IOException {
    Path root = repoRoot();
    Set<String> needed = requiredSymbols(root);
    assertFalse(needed.isEmpty(), "the source scan found no base symbol; did base-api.sh change?");

    String tag = newestLedgerCarryingAll(root, needed);
    assertNotNull(tag,
        "no checked-in ledger carries every base symbol the sources use; base-api.sh check would "
            + "call this a source-only requirement — add the new release's ledger");

    // The ledger is named by release tag (v1.2.0); the plugin model declares bare versions, the
    // same way the base's manifest carries Implementation-Version=1.2.0.
    String floor = tag.startsWith("v") ? tag.substring(1) : tag;

    for (String name : PROPERTIES) {
      Path p = root.resolve(name);
      assertTrue(Files.isRegularFile(p), name + " is missing");
      Properties props = new Properties();
      try (InputStream in = Files.newInputStream(p)) {
        props.load(in);
      }
      String min = props.getProperty("plugin.minimumAgentVersion");
      assertTrue(min != null && !min.trim().isEmpty(),
          name + " declares no plugin.minimumAgentVersion");
      assertEquals(floor, min.trim(), name + " must declare plugin.minimumAgentVersion=" + floor
          + " (the newest published base that carries every symbol its sources use)");
    }
  }

  /**
   * {@code base-api.sh required} — the scan {@code base-api.sh check} derives its requirement from.
   * One symbol per line: {@code C com.…X} for a class, {@code M com.…X#member} for a member.
   */
  private static Set<String> requiredSymbols(Path root) throws IOException {
    Path script = root.resolve("scripts/ci/base-api.sh");
    Process p = new ProcessBuilder("bash", script.toString(), "required")
        .redirectErrorStream(true).start();
    Set<String> symbols = new HashSet<>();
    try (BufferedReader r = new BufferedReader(
        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
      String line;
      while ((line = r.readLine()) != null) {
        line = line.trim();
        if (line.startsWith("C ")) {
          symbols.add(line.substring(2).trim());
        } else if (line.startsWith("M ")) {
          symbols.add(line.substring(2).trim());
        }
      }
    }
    int exit;
    try {
      exit = p.waitFor();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      fail("interrupted while scanning the sources");
      return symbols;
    }
    if (exit != 0) {
      fail("base-api.sh required exited " + exit + " without a usable scan");
    }
    return symbols;
  }

  /** The newest published tag whose ledger carries everything {@code needed} names. */
  private static String newestLedgerCarryingAll(Path root, Set<String> needed) throws IOException {
    Matcher m = Pattern.compile("^(v\\d+\\.\\d+\\.\\d+)-published\\.txt$").matcher("");
    List<String> tags = new ArrayList<>();
    try (Stream<Path> files = Files.list(root.resolve(RES))) {
      files.map(f -> f.getFileName().toString()).forEach(n -> {
        if (m.reset(n).matches()) {
          tags.add(m.group(1));
        }
      });
    }
    tags.sort((a, b) -> compareVersions(numbers(a), numbers(b)));
    Collections.reverse(tags); // newest first: the first ledger that suffices is the floor

    for (String tag : tags) {
      if (ledger(root, tag).containsAll(needed)) {
        return tag;
      }
    }
    return null;
  }

  private static Set<String> ledger(Path root, String tag) throws IOException {
    Set<String> out = new HashSet<>();
    for (String line : Files.readAllLines(root.resolve(RES).resolve(tag + "-published.txt"),
        StandardCharsets.UTF_8)) {
      line = line.trim();
      if (line.startsWith("C ")) {
        out.add(line.substring(2).trim());
      } else if (line.startsWith("M ")) {
        out.add(line.substring(2).trim());
      }
    }
    return out;
  }

  private static int compareVersions(List<Integer> x, List<Integer> y) {
    for (int i = 0; i < 3; i++) {
      int c = Integer.compare(x.get(i), y.get(i));
      if (c != 0) {
        return c;
      }
    }
    return 0;
  }

  private static List<Integer> numbers(String tag) {
    List<Integer> out = new ArrayList<>();
    Matcher m = Pattern.compile("\\d+").matcher(tag);
    while (m.find() && out.size() < 3) {
      out.add(Integer.parseInt(m.group()));
    }
    while (out.size() < 3) {
      out.add(0);
    }
    return out;
  }

  /**
   * The reactor root. Surefire's working directory is the module (core), so walk up to the
   * directory that holds both {@code agent/src/main/resources} and the ledgers, instead of
   * trusting {@code user.dir} to be the root.
   */
  private static Path repoRoot() {
    Path dir = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
    while (dir != null) {
      if (Files.isDirectory(dir.resolve("agent/src/main/resources"))
          && Files.isDirectory(dir.resolve(RES))) {
        return dir;
      }
      dir = dir.getParent();
    }
    fail("could not locate the reactor root from " + System.getProperty("user.dir"));
    return null;
  }
}
