import com.github.cc11001100.weavergirl.api.taint.Taint;

/**
 * Standalone proof of the derived-value propagation chains (docs/taint-problems/10-derived-values.md).
 *
 * <p>Compile against weaver-girl-api and run with the agent on the boot class path:
 *
 * <pre>
 * javac -cp weaver-girl-api-1.1.0.jar Derived.java
 * java -Dweavergirl.taint.derivedArithmetic=true -Dweavergirl.taint.arrayStore=true \
 *      -Xbootclasspath/a:weaver-girl-api-1.1.0.jar \
 *      -javaagent:weaver-girl-agent-1.1.0.jar=taint=true \
 *      -cp . Derived
 * </pre>
 *
 * <p>Every case runs in its own scope, the way the bench runs one request per case: the derived
 * registry is keyed on value, so two cases sharing a scope would see each other's numbers.
 */
public class Derived {

  /** An int derived from a String length, rendered through concat. */
  private static String intRoundTrip(String raw) {
    int n = raw.length() + 10086;
    return "v" + n;
  }

  /** A long derived from a String length, rendered through concat. */
  private static String longRoundTrip(String raw) {
    long n = raw.length() + 10086L;
    return "v" + n;
  }

  /** A float derived from a String length, rendered through StringBuilder.append(float). */
  private static String floatRoundTrip(String raw) {
    float n = raw.length() + 10086.5F;
    return "v" + n;
  }

  /** Per-character hex render: toCharArray -> Integer.toHexString. */
  private static String hexRender(String raw) {
    StringBuilder out = new StringBuilder();
    for (char c : raw.toCharArray()) {
      out.append(Integer.toHexString(c));
    }
    return out.toString();
  }

  /** A char[] slot rebuilt from a tainted charAt. */
  private static String charArrayRebuild(String raw) {
    char[] chars = "[]".toCharArray();
    chars[1] = raw.charAt(0);
    return new String(chars);
  }

  /** Runs {@code producer} over a freshly tagged request value, in its own scope. */
  private static void report(String name, Factory producer, String payload, boolean expected) {
    Taint.openScope();
    String raw = new String(payload);
    Taint.tag(raw, "http.parameter:q");
    String result = producer.make(raw);
    boolean tainted = Taint.isTainted(result);
    Taint.closeScope();
    System.out.println(String.format("%-6s -> %-8s tainted=%s", name, result, tainted));
    if (tainted != expected) {
      throw new IllegalStateException(name + ": expected tainted=" + expected);
    }
  }

  /** Runs {@code producer} over a constant, in a fresh scope with nothing tagged. */
  private static void reportClean(String name, Factory producer, String constant) {
    Taint.openScope();
    String result = producer.make(new String(constant));
    boolean tainted = Taint.isTainted(result);
    Taint.closeScope();
    System.out.println(String.format("%-6s -> %-8s tainted=%s", name, result, tainted));
    if (tainted) {
      throw new IllegalStateException(name + ": a constant was reported as attacker data");
    }
  }

  private interface Factory {
    String make(String raw);
  }

  public static void main(String[] args) {
    report("int", Derived::intRoundTrip, "10086", true);
    report("long", Derived::longRoundTrip, "10086", true);
    report("float", Derived::floatRoundTrip, "100.86", true);
    report("hex", Derived::hexRender, "abc", true);
    report("chars", Derived::charArrayRebuild, "abc", true);
    // The constant control: nothing was tagged, so nothing may report.
    reportClean("clean", Derived::intRoundTrip, "10086");
    System.out.println("all derived-value chains carry the flow; the constant control stays clean");
  }
}
