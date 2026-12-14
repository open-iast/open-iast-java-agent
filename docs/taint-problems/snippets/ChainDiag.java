import com.github.cc11001100.weavergirl.api.taint.Taint;

/**
 * Standalone diagnosis of the chain links the taint bench's {@code ck-*} cases measured as gaps
 * on 2026-12-14 (docs/taint-problems/11-chain-links.md).
 *
 * <p>Each probe copies the bench's link code verbatim and reports where the mark is lost:
 * {@code mark=true} on a value means {@link Taint#isTainted} still sees its origin. A probe that
 * never produces {@code mark=true} at any stage is a propagation gap; one whose stage marks are
 * all true but whose returned value is a clean literal is a bench case-design error.
 *
 * <pre>
 * javac -cp weaver-girl-api-1.1.0.jar ChainDiag.java
 * java -Dweavergirl.taint.derivedArithmetic=true -Dweavergirl.taint.arrayStore=true \
 *      -Xbootclasspath/a:weaver-girl-api-1.1.0.jar \
 *      -javaagent:weaver-girl-agent-1.1.0.jar=taint=true \
 *      -cp . ChainDiag
 * </pre>
 */
public class ChainDiag {

  private static void mark(String stage, Object value, boolean expected) {
    boolean actual = value != null && Taint.isTainted(value);
    String text = value instanceof String ? (String) value : String.valueOf(value);
    if (text.length() > 40) {
      text = text.substring(0, 40) + "...";
    }
    System.out.println(String.format("  %-28s mark=%-5s expected=%-5s  %s",
        stage, actual, expected, text));
  }

  private interface Factory {
    Object make(String raw) throws Exception;
  }

  private static void probe(String name, Factory factory, boolean expectFinal) {
    System.out.println("== " + name);
    Taint.openScope();
    String raw = new String("zqx9tw");
    Taint.tag(raw, "http.parameter:q");
    try {
      Object out = factory.make(raw);
      mark("final", out, expectFinal);
    } catch (Throwable t) {
      System.out.println("  threw " + t);
    } finally {
      Taint.closeScope();
    }
  }

  static byte[] readAll(java.io.Reader reader) throws java.io.IOException {
    StringBuilder out = new StringBuilder();
    char[] buffer = new char[64];
    int read;
    while ((read = reader.read(buffer)) != -1) {
      out.append(buffer, 0, read);
    }
    return out.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
  }

  public static void main(String[] args) throws Exception {
    // collection: list.sort then iterate
    probe("sortedThenGet", raw -> {
      java.util.List<String> list = new java.util.ArrayList<String>();
      list.add(raw);
      list.add("aaa");
      list.add("zzz");
      java.util.Collections.sort(list);
      for (String value : list) {
        if (!"aaa".equals(value) && !"zzz".equals(value)) {
          mark("list element", value, true);
          return value;
        }
      }
      return "";
    }, true);

    probe("retainAll", raw -> {
      java.util.List<String> list = new java.util.ArrayList<String>();
      list.add("keep");
      list.add(raw);
      list.retainAll(java.util.Collections.singletonList(raw));
      return list.isEmpty() ? "" : list.get(list.size() - 1);
    }, true);

    probe("queueDrain", raw -> {
      java.util.Deque<String> deque = new java.util.ArrayDeque<String>();
      deque.addLast("a");
      deque.addLast(raw);
      deque.pollFirst();
      return deque.isEmpty() ? "" : deque.pollFirst();
    }, true);

    probe("dequeDescendingIterator", raw -> {
      java.util.Deque<String> deque = new java.util.ArrayDeque<String>();
      deque.addLast("tail");
      deque.addLast(raw);
      java.util.Iterator<String> it = deque.descendingIterator();
      return it.hasNext() ? it.next() : "";
    }, true);

    probe("stackTraceDigest", raw -> {
      try {
        throw new IllegalStateException(raw);
      } catch (IllegalStateException caught) {
        return caught.getMessage() == null ? "" : caught.getMessage();
      }
    }, true);

    probe("charset:decoder", raw -> {
      java.nio.charset.CharsetDecoder decoder = java.nio.charset.StandardCharsets.UTF_8.newDecoder();
      java.nio.CharBuffer cb = decoder.decode(
          java.nio.ByteBuffer.wrap(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
      mark("char buffer", cb, true);
      return cb.toString();
    }, true);

    probe("charset:encoder", raw -> {
      java.nio.charset.CharsetEncoder encoder = java.nio.charset.StandardCharsets.UTF_8.newEncoder();
      java.nio.ByteBuffer buffer = encoder.encode(java.nio.CharBuffer.wrap(raw));
      mark("byte buffer", buffer, true);
      byte[] out = new byte[buffer.remaining()];
      buffer.get(out);
      mark("byte array", out, true);
      return new String(out, java.nio.charset.StandardCharsets.UTF_8);
    }, true);

    probe("charset:inputStreamReader", raw -> {
      java.io.InputStreamReader reader = new java.io.InputStreamReader(
          new java.io.ByteArrayInputStream(raw.getBytes(java.nio.charset.StandardCharsets.UTF_16)),
          java.nio.charset.StandardCharsets.UTF_16);
      char[] chars = new char[64];
      int read = reader.read(chars);
      mark("char[] buffer", chars, true);
      byte[] bytes = readAll(reader);
      return new String(bytes, java.nio.charset.StandardCharsets.UTF_16);
    }, true);

    probe("charset:outputStreamWriter", raw -> {
      java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
      java.io.StringWriter ignored = new java.io.StringWriter();
      try (java.io.OutputStreamWriter writer =
          new java.io.OutputStreamWriter(bytes, java.nio.charset.StandardCharsets.UTF_16)) {
        writer.write(raw);
      }
      mark("byte out", bytes, true);
      return bytes.toString("UTF-16");
    }, true);

    probe("stream:objectStream", raw -> {
      java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
      try (java.io.ObjectOutputStream out = new java.io.ObjectOutputStream(bytes)) {
        out.writeObject(raw);
      }
      mark("byte out", bytes, true);
      byte[] data = bytes.toByteArray();
      mark("byte array", data, true);
      try (java.io.ObjectInputStream in =
          new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(data))) {
        Object back = in.readObject();
        mark("deserialized", back, true);
        return back;
      }
    }, true);

    probe("stream:bufferedInputStream", raw -> {
      java.io.BufferedInputStream in = new java.io.BufferedInputStream(
          new java.io.ByteArrayInputStream(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
      byte[] buffer = new byte[512];
      int read = in.read(buffer);
      mark("byte array", buffer, true);
      return read <= 0 ? "" : new String(buffer, 0, read, java.nio.charset.StandardCharsets.UTF_8);
    }, true);

    probe("stream:pipeStream", raw -> {
      java.io.PipedOutputStream out = new java.io.PipedOutputStream();
      final java.io.PipedInputStream in = new java.io.PipedInputStream(out, 4096);
      final byte[] bytes = raw.getBytes(java.nio.charset.StandardCharsets.UTF_8);
      Thread writer = new Thread(() -> {
        try {
          out.write(bytes);
        } catch (java.io.IOException ignored) {
          // the reader closed
        } finally {
          try { out.close(); } catch (java.io.IOException ignored) { }
        }
      });
      writer.setDaemon(true);
      writer.start();
      byte[] buffer = new byte[4096];
      int read = in.read(buffer);
      writer.join(2000);
      mark("byte array", buffer, true);
      return read <= 0 ? "" : new String(buffer, 0, read, java.nio.charset.StandardCharsets.UTF_8);
    }, true);

    probe("stream:serializationToCharset", raw -> {
      java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
      try (java.io.ObjectOutputStream out = new java.io.ObjectOutputStream(bytes)) {
        out.writeObject(raw);
      }
      mark("byte out", bytes, true);
      String text = bytes.toString("UTF-8");
      mark("toString", text, true);
      return text;
    }, true);

    probe("parse:xmlDocumentText", raw -> {
      javax.xml.parsers.DocumentBuilderFactory factory =
          javax.xml.parsers.DocumentBuilderFactory.newInstance();
      factory.setExpandEntityReferences(false);
      org.w3c.dom.Document doc = factory.newDocumentBuilder()
          .parse(new java.io.ByteArrayInputStream(("<v>" + raw + "</v>")
              .getBytes(java.nio.charset.StandardCharsets.UTF_8)));
      String text = doc.getDocumentElement().getTextContent();
      mark("parsed text", text, true);
      return text;
    }, true);

    probe("parse:propertiesLoadValue", raw -> {
      java.util.Properties properties = new java.util.Properties();
      properties.load(new java.io.StringReader("key=" + raw));
      String value = properties.getProperty("key", "");
      mark("property", value, true);
      return value;
    }, true);

    probe("identity:serializeClone", raw -> {
      java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
      try (java.io.ObjectOutputStream out = new java.io.ObjectOutputStream(bytes)) {
        out.writeObject(raw);
      }
      try (java.io.ObjectInputStream in =
          new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(bytes.toByteArray()))) {
        Object back = in.readObject();
        mark("clone", back, true);
        return back;
      }
    }, true);

    System.out.println("done");
  }
}
