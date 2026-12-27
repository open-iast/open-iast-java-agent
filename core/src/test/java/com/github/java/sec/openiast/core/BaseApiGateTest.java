package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.Test;

/**
 * The gate on the one piece of the stack this product does not control: the weaver-girl-api jar
 * the build compiles against.
 *
 * <p>The product depends on {@code weaver-girl-api} at {@code provided} scope, and that artifact
 * has two flavours that are not the same API surface — the published JitPack tag {@code v1.1.0}
 * (2026-12-10) and a base built from source. Product code that needs symbols the tag never had
 * ({@code ThreadStacks}, the propagation-observer seam, the caller resolver) can only ship
 * against a base release that carries them. Without this test the only symptom of a wrong
 * flavour is a wall of {@code 找不到符号} lines during {@code mvn compile}, which never says
 * which base to use; with it, the release checklist has one red test that names every symbol.
 *
 * <p>The requirement is derived from the sources at run time (the same rule as
 * {@code ./scripts/ci/base-api.sh required}), so this test cannot drift from the code it guards.
 * {@code core/src/test/resources/base-api/v1.1.0-published.txt} is a snapshot of the published
 * tag's class/member names; it exists to tell "the jar in use is the tag" from "the jar in use
 * is a base that lacks this symbol", which are different fixes.
 *
 * <p>Point it at a specific jar with {@code -Dopeniast.base.jar=/path/to/weaver-girl-api.jar};
 * that is how the "the published tag cannot build this product" case is demonstrated without
 * swapping the build's dependency.
 */
class BaseApiGateTest {

  /** The published tag's artifact as JitPack serves it; named in failures so the flavour shows. */
  private static final String PUBLISHED_SHA1 = "524d6d50c85be1fd00340534509a750ef9eb968e";

  private static final String BASE_API_PACKAGE = "com.github.cc11001100.weavergirl";
  private static final String PUBLISHED_LEDGER = "/base-api/v1.1.0-published.txt";

  @Test
  void theBaseInUseProvidesEverySymbolTheSourcesName() throws Exception {
    File jar = baseApiJar();
    Set<String> present = classEntries(jar);
    Requirement req = scanSources(present, publishedClasses());

    List<String> missing = new ArrayList<>();
    for (String c : req.classes) {
      if (!present.contains(c)) {
        missing.add("class  " + c);
      }
    }
    Set<String> owners = new LinkedHashSet<>();
    for (String m : req.members) {
      String owner = m.substring(0, m.indexOf('#'));
      if (present.contains(owner)) {
        owners.add(owner);
      }
    }
    Map<String, String> dump = javap(jar, owners);
    for (String m : req.members) {
      String owner = m.substring(0, m.indexOf('#'));
      String name = m.substring(m.indexOf('#') + 1);
      if (!present.contains(owner)) {
        continue; // the class itself is already reported, and names the real gap
      }
      // `Outer.Name` in source is a nested type or a member; only the jar can settle which.
      if (!declares(dump.get(owner), name) && !present.contains(owner + "$" + name)) {
        missing.add("member " + owner + "#" + name);
      }
    }

    if (!missing.isEmpty()) {
      String sha1 = sha1Of(jar);
      StringBuilder why = new StringBuilder();
      String tagFlavour = PUBLISHED_SHA1.equals(sha1)
          ? "the published JitPack v1.1.0 tag (2026-12-10)"
          : "a base built at " + jar;
      why.append(missing.size()).append(" of ").append(req.classes.size() + req.members.size())
          .append(" symbols this product uses are absent from ").append(tagFlavour)
          .append(" [sha1 ").append(sha1).append("]:\n  ")
          .append(String.join("\n  ", missing));
      List<String> sourceOnly = new ArrayList<>();
      for (String line : missing) {
        if (!publishedHas(req.published, req.publishedMembers, line)) {
          sourceOnly.add(line.substring(line.indexOf(' ') + 1).trim());
        }
      }
      if (!sourceOnly.isEmpty()) {
        why.append("\n\n").append(sourceOnly.size())
            .append(" of them never existed in the published tag at all:\n  ")
            .append(String.join("\n  ", sourceOnly))
            .append("\n=> this product needs a weaver-girl built from source"
                + " (./mvnw install in the base repository), or a base tag that carries them."
                + " See docs/release-readiness.md §2 and ./scripts/ci/base-api.sh.");
      } else {
        why.append("\n=> every missing symbol is in the published tag; check that the jar in use"
            + " is really the tag's artifact.");
      }
      fail(why.toString());
    }
  }

  /**
   * Guards the snapshot: the published ledger is an input the gate trusts, so it must still
   * describe the tag it claims to. Re-deriving it needs the tag's jar, which a unit test does
   * not have; the cheapest honest check is that it has the shape the parser expects and that
   * the symbols the gate relies on for classification are in it.
   */
  @Test
  void thePublishedSnapshotStillDescribesTheTag() throws Exception {
    Set<String> classes = publishedClasses();
    Set<String> members = publishedMembers();
    assertTrue(classes.size() > 200, "the tag's snapshot should list the whole api jar: " + classes.size());
    assertTrue(members.size() > 1000, "the tag's snapshot should list the tag's members: " + members.size());
    for (String mustHave : new String[] {
        BASE_API_PACKAGE + ".api.taint.TaintBridge",
        BASE_API_PACKAGE + ".api.taint.TaintBridge$SinkObserver",
        BASE_API_PACKAGE + ".api.interceptor.MethodInvocation",
        BASE_API_PACKAGE + ".api.probe.SinkSensor$SinkSite"}) {
      assertTrue(classes.contains(mustHave), "snapshot lost a class the product relies on: " + mustHave);
    }
  }

  // --- helpers -----------------------------------------------------------------------------

  /** What the sources ask of the base: classes, `Owner#member` pairs, and the nested-name view. */
  private static final class Requirement {
    final Set<String> classes = new LinkedHashSet<>();
    final Set<String> members = new LinkedHashSet<>();
    final Set<String> published = new LinkedHashSet<>();
    final Set<String> publishedMembers = new LinkedHashSet<>();
  }

  private static Requirement scanSources(Set<String> jarClasses, Set<String> published) throws IOException {
    Requirement req = new Requirement();
    req.published.addAll(published);
    req.publishedMembers.addAll(publishedMembers());
    Map<String, String> imports = new LinkedHashMap<>();
    List<String> code = new ArrayList<>();
    for (File source : mainSources()) {
      String text = stripCommentsAndLiterals(read(source));
      code.add(text);
      Matcher m = Pattern.compile("import +(" + Pattern.quote(BASE_API_PACKAGE) + "[\\w.]*)\\s*;")
          .matcher(text);
      while (m.find()) {
        String fq = m.group(1);
        imports.put(fq.substring(fq.lastIndexOf('.') + 1), fq);
        req.classes.add(fq);
      }
    }
    for (String text : code) {
      for (Map.Entry<String, String> e : imports.entrySet()) {
        Matcher m = Pattern.compile("(?<![\\w.])" + Pattern.quote(e.getKey())
            + "\\.([A-Za-z_$][\\w$]*)").matcher(text);
        while (m.find()) {
          String owner = e.getValue();
          String name = m.group(1);
          if (req.published.contains(owner + "$" + name)) {
            req.classes.add(owner + "$" + name);     // a nested type named through its outer
          } else {
            req.members.add(owner + "#" + name);
          }
        }
      }
      // A fully qualified reference names class and symbol without an import; the longest
      // prefix that either ledger knows settles which segment is which, and a class neither
      // knows is recorded whole so the failure names it.
      Matcher fq = Pattern.compile(Pattern.quote(BASE_API_PACKAGE) + "\\.([\\w$.]+)").matcher(text);
      while (fq.find()) {
        String[] parts = (BASE_API_PACKAGE + "." + fq.group(1)).split("\\.");
        boolean resolved = false;
        for (int i = parts.length - 1; i > 2 && !resolved; i--) {
          String prefix = String.join(".", java.util.Arrays.copyOfRange(parts, 0, i));
          if (ownsClass(prefix, req.published, jarClasses)) {
            if (i < parts.length) {
              req.members.add(prefix + "#" + parts[i]);
            } else {
              req.classes.add(prefix);
            }
            resolved = true;
          }
        }
        if (!resolved) {
          req.classes.add(BASE_API_PACKAGE + "." + fq.group(1));
        }
      }
    }
    return req;
  }

  /**
   * Whether a prefix names a class the product could plausibly be using: an outer class of the
   * published tag, a nested type of it, or any class the jar in use has.
   */
  private static boolean ownsClass(String prefix, Set<String> published, Set<String> jarClasses) {
    if (published.contains(prefix) || published.contains(prefix.replace('.', '$')
        .replaceFirst("\\$.*$", "")) || jarClasses.contains(prefix)) {
      return true;
    }
    // `Outer$Inner` is how the ledger spells a nested type; source writes `Outer.Inner`
    int lastDot = prefix.lastIndexOf('.');
    return lastDot > 0 && published.contains(prefix.substring(0, lastDot) + "$"
        + prefix.substring(lastDot + 1));
  }

  /** Whether a reported gap was already a gap in the published tag (i.e. it is genuinely new API). */
  private static boolean publishedHas(Set<String> classes, Set<String> members, String reported) {
    String sym = reported.substring(reported.indexOf(' ') + 1).trim();
    if (reported.trim().startsWith("class")) {
      return classes.contains(sym);
    }
    String owner = sym.substring(0, sym.indexOf('#'));
    String name = sym.substring(sym.indexOf('#') + 1);
    return members.contains(owner + "#" + name) || classes.contains(owner + "$" + name);
  }

  private static File baseApiJar() throws IOException {
    String override = System.getProperty("openiast.base.jar");
    if (override != null && !override.isEmpty()) {
      File f = new File(override);
      assertTrue(f.isFile(), "openiast.base.jar does not exist: " + override);
      return f;
    }
    try {
      Class<?> probe = Class.forName(BASE_API_PACKAGE + ".api.taint.TaintBridge", false,
          BaseApiGateTest.class.getClassLoader());
      URI location = probe.getProtectionDomain().getCodeSource().getLocation().toURI();
      File f = new File(location);
      assertTrue(f.isFile(), "the base API is not a jar on the test classpath: " + f);
      return f;
    } catch (ClassNotFoundException e) {
      throw new AssertionError("weaver-girl-api is not on the test classpath", e);
    } catch (java.net.URISyntaxException e) {
      throw new AssertionError(e);
    }
  }

  private static Set<String> classEntries(File jar) throws IOException {
    Set<String> names = new LinkedHashSet<>();
    try (ZipFile zip = new ZipFile(jar)) {
      Enumeration<? extends ZipEntry> entries = zip.entries();
      while (entries.hasMoreElements()) {
        String n = entries.nextElement().getName();
        if (n.endsWith(".class") && !n.startsWith("META-INF/")) {
          names.add(n.substring(0, n.length() - 6).replace('/', '.'));
        }
      }
    }
    return names;
  }

  /** One javap process over every owner, keyed by owner, because one process per symbol is slow. */
  private static Map<String, String> javap(File jar, Set<String> owners)
      throws IOException, InterruptedException {
    Map<String, String> out = new LinkedHashMap<>();
    if (owners.isEmpty()) {
      return out;
    }
    List<String> cmd = new ArrayList<>();
    cmd.add(new File(new File(System.getProperty("java.home"), "bin"), "javap").getPath());
    cmd.add("-public");
    cmd.add("-classpath");
    cmd.add(jar.getPath());
    cmd.addAll(owners);
    Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
    String text;
    try (InputStream in = p.getInputStream()) {
      ByteArrayOutputStream buf = new ByteArrayOutputStream();
      byte[] chunk = new byte[8192];
      int read;
      while ((read = in.read(chunk)) != -1) {
        buf.write(chunk, 0, read);
      }
      text = new String(buf.toByteArray(), StandardCharsets.UTF_8);
    }
    p.waitFor();
    for (String owner : owners) {
      // javap separates classes with a blank line; the first line after it names the class.
      int at = text.lastIndexOf("class " + owner + " {");
      out.put(owner, at < 0 ? "" : text.substring(at).split("\n\n", 2)[0]);
    }
    return out;
  }

  /**
   * Whether javap's dump declares `name`. Field and method lines end the name with `;` or `(`;
   * nested types are checked by the caller against the jar's entry list instead, because a
   * nested type that javap prints under its outer class is still a symbol the product can use.
   */
  private static boolean declares(String dump, String name) {
    return dump != null
        && Pattern.compile("\\b" + Pattern.quote(name) + "[^\\w$]*[;(]").matcher(dump).find();
  }

  private static Set<String> publishedClasses() throws IOException {
    return readLedger(true);
  }

  private static Set<String> publishedMembers() throws IOException {
    return readLedger(false);
  }

  private static Set<String> readLedger(boolean wantClasses) throws IOException {
    Set<String> out = new LinkedHashSet<>();
    try (InputStream in = BaseApiGateTest.class.getResourceAsStream(PUBLISHED_LEDGER)) {
      if (in == null) {
        throw new AssertionError("published ledger missing from test resources: " + PUBLISHED_LEDGER);
      }
      BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
      String line;
      while ((line = reader.readLine()) != null) {
        line = line.trim();
        if (wantClasses && line.startsWith("C ")) {
          out.add(line.substring(2));
        } else if (!wantClasses && line.startsWith("M ")) {
          out.add(line.substring(2));
        }
      }
    }
    return out;
  }

  private static String sha1Of(File f) throws IOException {
    try (FileInputStream in = new FileInputStream(f)) {
      MessageDigest md;
      try {
        md = MessageDigest.getInstance("SHA-1");
      } catch (NoSuchAlgorithmException e) {
        throw new AssertionError(e);
      }
      byte[] chunk = new byte[8192];
      int read;
      while ((read = in.read(chunk)) != -1) {
        md.update(chunk, 0, read);
      }
      StringBuilder hex = new StringBuilder();
      for (byte b : md.digest()) {
        hex.append(String.format("%02x", b));
      }
      return hex.toString();
    }
  }

  /** Every module's main sources, found relative to the core module surefire runs in. */
  private static List<File> mainSources() throws IOException {
    List<File> files = new ArrayList<>();
    File root = new File("..").getCanonicalFile();
    File[] modules = root.listFiles();
    if (modules == null) {
      throw new AssertionError("cannot list the reactor from " + root);
    }
    for (File module : modules) {
      File src = new File(module, "src/main/java");
      if (src.isDirectory()) {
        collect(src, files);
      }
    }
    assertTrue(files.size() > 50, "expected the product's main sources under " + root);
    return files;
  }

  private static void collect(File dir, List<File> into) {
    File[] children = dir.listFiles();
    if (children == null) {
      return;
    }
    for (File child : children) {
      if (child.isDirectory()) {
        collect(child, into);
      } else if (child.getName().endsWith(".java")) {
        into.add(child);
      }
    }
  }

  private static String read(File f) throws IOException {
    return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
  }

  /**
   * Comments and literals out: a base symbol named in javadoc or in a message is not a
   * dependency, and counting it would make the requirement lie in the safe direction.
   */
  private static String stripCommentsAndLiterals(String text) {
    StringBuilder out = new StringBuilder(text.length());
    int i = 0;
    int n = text.length();
    while (i < n) {
      char c = text.charAt(i);
      if (c == '/' && i + 1 < n && text.charAt(i + 1) == '/') {
        while (i < n && text.charAt(i) != '\n') {
          i++;
        }
      } else if (c == '/' && i + 1 < n && text.charAt(i + 1) == '*') {
        int end = text.indexOf("*/", i + 2);
        i = end < 0 ? n : end + 2;
        out.append(' ');
      } else if (c == '"' || c == '\'') {
        char quote = c;
        i++;
        while (i < n) {
          char d = text.charAt(i);
          if (d == '\\') {
            i += 2;
            continue;
          }
          i++;
          if (d == quote) {
            break;
          }
        }
        out.append(' ');
      } else {
        out.append(c);
        i++;
      }
    }
    return out.toString();
  }
}
