// Reproduction for the amplification problem (docs/taint-problems/01-amplification.md).
// Compile/run against the installed weaver-girl-api jar:
//   javac -cp ~/.m2/repository/io/github/cc11001100/weaver-girl-api/1.0.0-SNAPSHOT/*.jar Amp.java
//   java  -cp .:$HOME/.m2/repository/io/github/cc11001100/weaver-girl-api/1.0.0-SNAPSHOT/*.jar Amp

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintPropagation;
import com.github.cc11001100.weavergirl.api.taint.TaintRange;
import java.util.List;

public class Amp {
  public static void main(String[] args) {
    Taint.openScope();
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 200; i++) {
      String part = new String("x" + i);
      Taint.tag(part, "http.parameter:p" + i);
      TaintPropagation.propagateAppend(sb, part, sb.length());
      sb.append(part);
    }
    long t0 = System.nanoTime();
    List<TaintRange> ranges = Taint.ranges(sb);
    long t1 = System.nanoTime();
    System.out.println("len=" + sb.length() + " ranges=" + ranges.size()
        + " lookupMs=" + (t1 - t0) / 1e6);
    System.out.println("bounded=" + (ranges.size() <= 64) + " tainted=" + Taint.isTainted(sb));
    Taint.closeScope();
  }
}
