package com.github.java.sec.openiast.core;

import com.github.java.sec.openiast.common.VulnTagTable;

/**
 * The tag table the core plugin installed, read by {@link SinkInterceptor}. A static holder
 * because the sink interceptor is inlined into application classes by the base and cannot hold a
 * plugin instance; it can only read a static field. The plugin sets the table in {@code init}.
 */
final class VulnTagTableHolder {

  private static volatile VulnTagTable table = VulnTagTable.defaults();

  private VulnTagTableHolder() {}

  static VulnTagTable get() {
    return table;
  }

  static void set(VulnTagTable next) {
    table = next == null ? VulnTagTable.defaults() : next;
  }
}
