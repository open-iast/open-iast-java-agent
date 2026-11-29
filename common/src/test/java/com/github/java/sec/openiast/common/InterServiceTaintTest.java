package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.LinkedHashSet;
import org.junit.jupiter.api.Test;

/** The cross-service taint header codec: source labels -> header value and back. */
class InterServiceTaintTest {

  @Test
  void roundTripsLabels() {
    LinkedHashSet<String> sources =
        new LinkedHashSet<String>(
            Arrays.asList("http.parameter:q", "http.header:x", "http.cookie:sid"));
    String encoded = InterServiceTaint.encode(sources);
    assertTrue(encoded != null && encoded.contains(";"));
    assertEquals(
        Arrays.asList("http.parameter:q", "http.header:x", "http.cookie:sid"),
        InterServiceTaint.decode(encoded));
  }

  @Test
  void encodeEscapesSeparatorsAndSpaces() {
    // A label with a ';' or space must survive the round trip.
    String encoded = InterServiceTaint.encode(new LinkedHashSet<String>(Arrays.asList("a;b", "c d")));
    assertEquals(Arrays.asList("a;b", "c d"), InterServiceTaint.decode(encoded));
  }

  @Test
  void emptyAndNullAreSafe() {
    assertNull(InterServiceTaint.encode(new LinkedHashSet<String>()));
    assertNull(InterServiceTaint.encode(null));
    assertTrue(InterServiceTaint.decode(null).isEmpty());
    assertTrue(InterServiceTaint.decode("").isEmpty());
  }

  @Test
  void distinctRemovesBlanksAndDuplicates() {
    assertEquals(
        new LinkedHashSet<String>(Arrays.asList("a", "b")),
        InterServiceTaint.distinct(Arrays.asList("a", "b", "a", "", null)));
  }
}
