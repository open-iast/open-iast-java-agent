package com.github.java.sec.openiast.core;

/**
 * The reporter the IDOR interceptor uses. A static holder because an interceptor is dispatched
 * by the base and cannot hold a plugin instance; the core plugin sets it in {@code init} and
 * clears it in {@code destroy}.
 */
final class IdorReporterHolder {

  private static volatile FindingReporter reporter;

  private IdorReporterHolder() {}

  static FindingReporter get() {
    return reporter;
  }

  static void set(FindingReporter next) {
    reporter = next;
  }
}
