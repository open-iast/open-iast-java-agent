package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Pins which taint facts the <em>real</em> agent establishes in a fresh JVM.
 *
 * <p>The in-process harness ({@code PluginTestHarness}) weaves exactly the classes a test names and
 * never touches the JDK, so it cannot answer "is the code-point stream's advice actually in
 * {@code java.util.stream.IntPipeline} by the time the application calls {@code toArray()}?" Only a
 * {@code -javaagent} launch can. This test forks such a JVM from the base agent jar, runs the fixed
 * matrix in {@code weaving-probe/WeavingProbe.java}, and compares every case against a baseline.
 *
 * <p><b>Why a baseline in a test and not an "all cases tainted" assertion.</b> Two compressed
 * read-back rows are expected to stay CLEAN on purpose (see the note at their baseline entries),
 * so the matrix pins a full row-by-row table. Five other rows were measured CLEAN on weaver-girl
 * 1.1.0 before the install-time retransform sweep landed — the classes were defined before the
 * second advice builder could weave them — and the base upgrade that fixed them turned this test
 * red until the baseline caught up, which is exactly the review this gate exists for. The failure
 * message lists the full matrix, so updating it is one edit, not an investigation.
 *
 * <p>The test skips (JUnit assumption) when the base agent jar is not resolvable from the local
 * Maven repository — the JitPack coordinate spelling is the default, and only a machine that
 * installed the base from source has the jar to point at.
 */
class JdkWeavingProbeTest {

  private static final Map<String, Boolean> BASELINE = new LinkedHashMap<String, Boolean>();

  private static File agentJar;
  private static File taintPluginJar;
  private static File apiJar;

  static {
    // true = the value is expected to carry the request's mark.
    baseline("string-substring", true);
    baseline("string-replaceall", true);
    baseline("pattern-matcher-replace", true);
    baseline("string-concat-implicit", true);
    baseline("chararray-roundtrip", true);
    baseline("codepoints-foreach-lambda", true);
    baseline("codepoints-foreach-methodref", true);
    baseline("lines-toarray", true);
    baseline("getbytes", true);
    baseline("baos-tobytearray", true);
    baseline("base64-roundtrip", true);
    baseline("urldecoder", true);
    baseline("scanner-token", true);
    // Fixed in the base by the install-time retransform sweep (SECOND_BUILDER_TYPES in
    // TaintInstrumentation) plus the StreamTransformer read half; recorded as CLEAN gaps in
    // docs/taint-weaving-gaps.md before that fix, now asserted as live behaviour.
    baseline("codepoints-toarray", true);
    baseline("codepoints-ctor", true);
    baseline("chars-toarray", true);
    baseline("bais-read", true);
    baseline("bais-read-array", true);
    // Still CLEAN by design, not by omission: a compressed body is read back with the taint intact
    // (the read side is woven), but nothing marks the array the compressor writes into — weaving
    // GZIPOutputStream's constructor rewrites Deflater.init, a native intrinsic whose recompiled
    // constructor SIGSEGVs the JVM. The base records that decision in TaintInstrumentation around
    // the GZIPInputStream mount ("The output (deflating) streams are NOT woven"). The real attack
    // surface (a compressed request body entering) is covered by the read side; the write side
    // stays unwoven on purpose.
    baseline("gzip-readback", false);
    baseline("zip-readback", false);
    // The attack-surface shape: the compressed array itself carries the request's mark and the app
    // inflates it. This is the read side that the fix armed, so it must be marked.
    baseline("gzip-inflate-attacker", true);
    baseline("zip-inflate-attacker", true);
    baseline("integer-valueof", true);
    baseline("integer-parseint", true);
    // Thread hand-off works: the base wraps the submitted task, so the worker sees the submitting
    // request's source AND values it derives there. (A value the worker hands back to the
    // submitting thread is deliberately out of scope: the request scope ends with the task.)
    baseline("executor-callable-sees-source", true);
    baseline("executor-callable-sees-derived", true);
    baseline("executor-runnable-sees-source", true);
    baseline("executor-runnable-sees-derived", true);
  }

  @BeforeAll
  static void locateAgent() {
    String version = property("weaver-girl.version", "1.1.0");
    File repository = new File(property(
        "weaver-girl.repoPath", System.getProperty("user.home") + "/.m2/repository"));
    File[] groupDirs = {
      // installed from source (the offline build path)
      new File(repository, "io/github/cc11001100/weaver-girl-agent/" + version),
      // JitPack's group id, when a machine resolved the base from JitPack instead
      new File(repository, "com/github/weaver-girl/weaver-girl/weaver-girl-agent/" + version),
    };
    for (File dir : groupDirs) {
      File jar = new File(dir, "weaver-girl-agent-" + version + ".jar");
      if (jar.isFile()) {
        agentJar = jar;
        break;
      }
    }
    // taint=true installs no interceptors of its own but DOES need the runtime-taint plugin jar:
    // TaintPlugin.init is what calls TaintInstrumentation.install. Without it the JDK is not woven
    // at all and the whole matrix reads CLEAN, which is not what this test is about.
    File runtimeTaint = new File(
        repository,
        "io/github/cc11001100/weaver-girl-runtime-taint/" + version
            + "/weaver-girl-runtime-taint-" + version + ".jar");
    if (runtimeTaint.isFile()) {
      taintPluginJar = runtimeTaint;
    }
    File api = new File(
        repository,
        "io/github/cc11001100/weaver-girl-api/" + version
            + "/weaver-girl-api-" + version + ".jar");
    if (api.isFile()) {
      apiJar = api;
    }
    assumeTrue(
        agentJar != null && taintPluginJar != null && apiJar != null,
        "base artifacts not installed locally (agent=" + agentJar + ", taint plugin="
            + taintPluginJar + ", api=" + apiJar + ")");
  }

  @Test
  @DisplayName("the real agent establishes the full fixed matrix of taint facts")
  void theRealAgentEstablishesTheMatrix() throws Exception {
    File work = tempDir();
    File classes = new File(work, "classes");
    assertTrue(classes.mkdirs());

    File probeSource = materializeProbe(work);
    compile(probeSource, classes);

    File plugins = new File(work, "plugins");
    assertTrue(plugins.mkdirs());
    copy(taintPluginJar, new File(plugins, "weaver-girl-runtime-taint.jar"));

    List<String> command = new ArrayList<String>();
    command.add(javaExecutable());
    command.add("-Xbootclasspath/a:" + apiJar.getAbsolutePath());
    command.add("-javaagent:" + agentJar.getAbsolutePath()
        + "=plugins=" + plugins.getAbsolutePath() + ",taint=true");
    command.add("-cp");
    command.add(classes.getAbsolutePath() + File.pathSeparator + apiJar.getAbsolutePath());
    command.add("WeavingProbe");

    ProcessBuilder builder = new ProcessBuilder(command);
    builder.directory(work);
    builder.redirectErrorStream(true);
    Process process = builder.start();
    String output;
    try {
      ByteArrayOutputStream buffer = new ByteArrayOutputStream();
      copyStream(process.getInputStream(), buffer);
      assertTrue(process.waitFor(180, TimeUnit.SECONDS), "probe JVM did not finish");
      output = buffer.toString("UTF-8");
    } finally {
      process.destroyForcibly();
    }

    Map<String, Boolean> observed = parse(output);
    assertTrue(
        output.contains("Picked up JAVA_TOOL_OPTIONS") || observed.size() > 0,
        "probe produced no CASE lines:\n" + output);
    // A missing case is a broken probe, not a clean JVM: fail rather than silently shrink the set.
    assertEquals(new ArrayList<String>(BASELINE.keySet()), new ArrayList<String>(observed.keySet()),
        "the probe must report exactly the baseline's cases");
    for (Map.Entry<String, Boolean> expected : BASELINE.entrySet()) {
      Boolean actual = observed.get(expected.getKey());
      if (expected.getValue().booleanValue() != actual.booleanValue()) {
        throw new AssertionError(
            "taint fact '" + expected.getKey() + "' changed: baseline="
                + verdict(expected.getValue()) + " observed=" + verdict(actual)
                + "\nfull matrix: " + observed
                + "\nsee docs/taint-weaving-gaps.md before updating the baseline"
                + "\n--- probe output ---\n" + independentLines(output));
      }
    }
  }

  private static Map<String, Boolean> parse(String output) {
    Map<String, Boolean> cases = new LinkedHashMap<String, Boolean>();
    for (String line : output.split("\\R")) {
      if (!line.startsWith("CASE ")) {
        continue;
      }
      String[] parts = line.split("\\s+");
      if (parts.length < 3) {
        continue;
      }
      cases.put(parts[1], "TAINTED".equals(parts[2]));
    }
    return cases;
  }

  /** Only the lines this test can act on, so a verbose agent log does not bury the diff. */
  private static String independentLines(String output) {
    StringBuilder filtered = new StringBuilder();
    for (String line : output.split("\\R")) {
      if (line.startsWith("CASE ") || line.contains("Exception") || line.contains("Error")) {
        filtered.append(line).append('\n');
      }
    }
    return filtered.toString();
  }

  private static String verdict(Boolean tainted) {
    return Boolean.TRUE.equals(tainted) ? "TAINTED" : "CLEAN";
  }

  private static void baseline(String id, boolean tainted) {
    BASELINE.put(id, Boolean.valueOf(tainted));
  }

  private static String property(String name, String fallback) {
    String value = System.getProperty(name);
    return value == null || value.isEmpty() ? fallback : value;
  }

  private static String javaExecutable() {
    File bin = new File(new File(System.getProperty("java.home"), "bin"), "java");
    return bin.isFile() ? bin.getAbsolutePath() : "java";
  }

  private static File tempDir() throws Exception {
    File dir = new File("target/weaving-probe-" + System.nanoTime());
    assertTrue(dir.mkdirs());
    dir.deleteOnExit();
    return dir;
  }

  /** Copies the probe out of test resources: javac wants a source tree, not a class path entry. */
  private static File materializeProbe(File work) throws Exception {
    InputStream in = JdkWeavingProbeTest.class.getResourceAsStream("/weaving-probe/WeavingProbe.java");
    assertTrue(in != null, "weaving-probe/WeavingProbe.java is missing from test resources");
    File target = new File(work, "WeavingProbe.java");
    try {
      OutputStream out = new FileOutputStream(target);
      try {
        copyStream(in, out);
      } finally {
        out.close();
      }
    } finally {
      in.close();
    }
    return target;
  }

  private static void compile(File source, File outDir) throws Exception {
    List<String> command = new ArrayList<String>();
    command.add(new File(new File(System.getProperty("java.home"), "bin"), "javac").getAbsolutePath());
    command.add("-cp");
    command.add(apiJar.getAbsolutePath());
    command.add("-d");
    command.add(outDir.getAbsolutePath());
    command.add(source.getAbsolutePath());
    ProcessBuilder builder = new ProcessBuilder(command);
    builder.redirectErrorStream(true);
    Process process = builder.start();
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    copyStream(process.getInputStream(), buffer);
    assertEquals(0, process.waitFor(), "probe did not compile:\n" + buffer.toString("UTF-8"));
  }

  private static void copy(File from, File to) throws Exception {
    InputStream in = new java.io.FileInputStream(from);
    try {
      OutputStream out = new FileOutputStream(to);
      try {
        copyStream(in, out);
      } finally {
        out.close();
      }
    } finally {
      in.close();
    }
  }

  private static void copyStream(InputStream in, OutputStream out) throws Exception {
    byte[] buffer = new byte[8192];
    int read;
    while ((read = in.read(buffer)) >= 0) {
      out.write(buffer, 0, read);
    }
  }
}
