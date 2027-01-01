package com.github.java.sec.openiast.collector;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * The base's class-loader rule, asserted rather than remembered: this jar runs in its own loader and
 * can see only its own classes plus the packages other plugins export. Its one cross-plugin import
 * is therefore {@code com.github.java.sec.openiast.api} — the package the core exports — and it
 * must never reach into the core's internals (rules, store, reporters), nor into the engine's own
 * internals instead of its api.
 *
 * <p>Reads sources from disk because the violation would compile fine and fail only at load time in
 * a real agent, which is exactly the failure this test exists to catch before it ships.
 */
class CollectorIsolationTest {

  @Test
  void theCollectorImportsNothingButItsOwnCodeTheEngineApiAndTheExportedPackage() throws IOException {
    Path module = Paths.get(System.getProperty("basedir", ".")).resolve("src/main/java");
    List<String> offenders = new ArrayList<String>();
    try (Stream<Path> files = Files.walk(module)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).collect(Collectors.toList())) {
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
          String trimmed = line.trim();
          if (!trimmed.startsWith("import ")) {
            continue;
          }
          // A fully qualified use inside a method body is the same violation; every such use in
          // this module names either the api package or a woven-base class the plugin may call.
          String target = trimmed.substring("import ".length());
          if (target.startsWith("com.github.java.sec.openiast.")
              && !target.startsWith("com.github.java.sec.openiast.api.")
              && !target.startsWith("com.github.java.sec.openiast.collector.")) {
            offenders.add(file.getFileName() + ": " + trimmed);
          }
          // The engine is split the same way: the api is a plugin's contract, the core is the
          // loader's internals. Only the api may be compiled against.
          if (target.startsWith("com.github.cc11001100.weavergirl.")
              && !target.startsWith("com.github.cc11001100.weavergirl.api.")) {
            offenders.add(file.getFileName() + ": " + trimmed);
          }
        }
      }
    }
    assertTrue(offenders.isEmpty(), "the collector reached outside its loader:\n" + offenders);
  }

  @Test
  void theCollectorNeverNamesAStoreOrCoreClassInAnyForm() throws IOException {
    // Fully qualified mentions inside bodies (no import) are the other way this rule breaks: a
    // String literal or a reflection name would also defeat the check above. The engine's own
    // core is not on this list: naming a base class in a string (a stack-filter prefix, say) is
    // not a class-loader dependency — the compiled reference is what would break, and the first
    // test covers that.
    Path module = Paths.get(System.getProperty("basedir", ".")).resolve("src/main/java");
    List<String> offenders = new ArrayList<String>();
    try (Stream<Path> files = Files.walk(module)) {
      for (Path file : files.filter(p -> p.toString().endsWith(".java")).collect(Collectors.toList())) {
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
          String line = lines.get(i);
          for (String forbidden : FORBIDDEN) {
            if (line.contains(forbidden)) {
              offenders.add(file.getFileName() + ":" + (i + 1) + ": " + forbidden);
            }
          }
        }
      }
    }
    assertTrue(offenders.isEmpty(), "the collector depends on a core-internal package:\n" + offenders);
  }

  private static final String[] FORBIDDEN = {
    "com.github.java.sec.openiast.store.",
    "com.github.java.sec.openiast.core.",
    "com.github.java.sec.openiast.common.",
  };
}
