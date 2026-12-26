import com.github.cc11001100.weavergirl.api.taint.Taint;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Base64;
import java.util.Scanner;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * One fixed matrix of taint facts, printed as machine-readable lines so a test can pin them.
 *
 * <p>This runs in its own JVM under the real {@code -javaagent}. It is not a unit test because the
 * facts it records are about bytecode: whether the agent's advice was in a class by the time that
 * class was first used. An in-process harness cannot answer that — it weaves only the classes a
 * test names, and never the JDK.
 *
 * <p>Every line is {@code CASE <id> TAINTED|CLEAN}. Which side is correct for each id lives in the
 * test (the baseline), not here, so this file describes the JVM and nothing more.
 *
 * <p>Java 8 on purpose: the product targets 8, and a probe written for a newer JDK would only
 * describe that JDK.
 */
public final class WeavingProbe {

  private static final String SOURCE = "http.parameter:q";

  /** Reused across cases so the compiler cannot fold a fresh builder per case into nothing. */
  private static final StringBuilder SHARED = new StringBuilder();

  private WeavingProbe() {}

  public static void main(String[] args) throws Exception {
    Taint.openScope();
    String raw = new String("abc123");
    Taint.tag(raw, SOURCE);

    // ---- string APIs that must stay covered ---------------------------------------------
    report("string-substring", raw.substring(1));
    report("string-replaceall", raw.replaceAll("a", "z"));
    report("pattern-matcher-replace", java.util.regex.Pattern.compile("a").matcher(raw).replaceAll("z"));
    report("string-concat-implicit", raw + "x");
    report("chararray-roundtrip", new String(raw.toCharArray()));

    SHARED.setLength(0);
    raw.codePoints().forEach(value -> SHARED.append((char) value));
    report("codepoints-foreach-lambda", SHARED.toString());

    StringBuilder viaMethodRef = new StringBuilder();
    raw.codePoints().forEach(viaMethodRef::append);
    report("codepoints-foreach-methodref", viaMethodRef.toString());

    // The reference-stream counterpart: lines() hands out a stream linked to the receiver, and
    // its terminal projects the link onto the elements it produces.
    Object[] lines = raw.lines().toArray();
    report("lines-toarray", lines.length == 0 ? null : lines[0]);

    // ---- byte / char carriers -------------------------------------------------------------
    byte[] bytes = raw.getBytes("UTF-8");
    report("getbytes", bytes);

    ByteArrayOutputStream written = new ByteArrayOutputStream();
    written.write(bytes);
    report("baos-tobytearray", written.toByteArray());

    report("base64-roundtrip", Base64.getDecoder().decode(Base64.getEncoder().encodeToString(bytes)));
    report("urldecoder", java.net.URLDecoder.decode(raw, "UTF-8"));

    Scanner scanner = new Scanner(raw).useDelimiter("1");
    if (scanner.hasNext()) {
      report("scanner-token", scanner.next());
    }
    scanner.close();

    // ---- code point streams ---------------------------------------------------------------
    int[] codePoints = raw.codePoints().toArray();
    report("codepoints-toarray", codePoints);
    report("codepoints-ctor", new String(codePoints, 0, codePoints.length));

    int[] chars = raw.chars().toArray();
    report("chars-toarray", chars);

    // ---- byte streams ---------------------------------------------------------------------
    ByteArrayInputStream streamRead = new ByteArrayInputStream(bytes);
    byte[] window = new byte[bytes.length];
    int count = streamRead.read(window, 0, window.length);
    System.out.println("TRACE bais-read count=" + count);
    report("bais-read", window);

    ByteArrayInputStream arrayRead = new ByteArrayInputStream(bytes);
    byte[] whole = new byte[bytes.length];
    arrayRead.read(whole);
    report("bais-read-array", whole);

    report("gzip-readback", gunzip(gzip(bytes)));
    report("zip-readback", unzip(zip(bytes)));

    // The attack-surface shape: the attacker ships a compressed body, the app inflates it. The
    // compressed array is the request value here, so the question is whether the read side carries
    // that mark back out — the write side (an app compressing its own parameter) is the unwoven one
    // and is what gzip-readback above measures.
    byte[] compressedBody = gzip(bytes);
    Taint.tag(compressedBody, SOURCE);
    report("gzip-inflate-attacker", gunzip(compressedBody));
    byte[] zippedBody = zip(bytes);
    Taint.tag(zippedBody, SOURCE);
    report("zip-inflate-attacker", unzip(zippedBody));

    // ---- boxed numbers --------------------------------------------------------------------
    String digits = raw.substring(3);
    report("integer-valueof", String.valueOf(Integer.valueOf(digits)));
    report("integer-parseint", String.valueOf(Integer.parseInt(digits)));

    // ---- thread hand-off ------------------------------------------------------------------
    // Two different questions, and they have two different answers:
    //   (1) does the worker SEE the submitting request's marks (that is what decides whether a
    //       sink running on the worker can be attributed to this request at all), and
    //   (2) is a value the worker derived still marked once it comes back to the submitting
    //       thread (a request-scoped scope normally ends with the task, so this is expected to be
    //       CLEAN and is pinned as a documented limitation, not a bug).
    ExecutorService pool = Executors.newSingleThreadExecutor();
    final boolean[] callableSeen = new boolean[2];
    pool.submit(
            new Callable<Boolean>() {
              @Override
              public Boolean call() {
                callableSeen[0] = Taint.isTainted(raw);
                callableSeen[1] = Taint.isTainted(raw.substring(0, 1));
                return callableSeen[0];
              }
            })
        .get(5, TimeUnit.SECONDS);

    final boolean[] runnableSeen = new boolean[2];
    final CountDownLatch latch = new CountDownLatch(1);
    pool.execute(
        new Runnable() {
          @Override
          public void run() {
            runnableSeen[0] = Taint.isTainted(raw);
            runnableSeen[1] = Taint.isTainted(raw.substring(0, 1));
            latch.countDown();
          }
        });
    latch.await(5, TimeUnit.SECONDS);
    pool.shutdownNow();

    System.out.println("CASE executor-callable-sees-source "
        + (callableSeen[0] ? "TAINTED" : "CLEAN"));
    System.out.println("CASE executor-callable-sees-derived "
        + (callableSeen[1] ? "TAINTED" : "CLEAN"));
    System.out.println("CASE executor-runnable-sees-source "
        + (runnableSeen[0] ? "TAINTED" : "CLEAN"));
    System.out.println("CASE executor-runnable-sees-derived "
        + (runnableSeen[1] ? "TAINTED" : "CLEAN"));

    Taint.closeScope();
  }

  private static byte[] gzip(byte[] plain) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    GZIPOutputStream gz = new GZIPOutputStream(out);
    gz.write(plain);
    gz.close();
    return out.toByteArray();
  }

  private static byte[] gunzip(byte[] compressed) throws IOException {
    return drain(new GZIPInputStream(new ByteArrayInputStream(compressed)));
  }

  private static byte[] zip(byte[] plain) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ZipOutputStream z = new ZipOutputStream(out);
    z.putNextEntry(new ZipEntry("entry"));
    z.write(plain);
    z.closeEntry();
    z.close();
    return out.toByteArray();
  }

  private static byte[] unzip(byte[] compressed) throws IOException {
    ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(compressed));
    in.getNextEntry();
    return drain(in);
  }

  /** {@code InputStream.readAllBytes} is Java 9+; the product targets 8. */
  private static byte[] drain(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[512];
    int read;
    while ((read = in.read(buffer)) > 0) {
      out.write(buffer, 0, read);
    }
    return out.toByteArray();
  }

  private static void report(String id, Object value) {
    System.out.println("CASE " + id + " " + (Taint.isTainted(value) ? "TAINTED" : "CLEAN"));
  }
}
