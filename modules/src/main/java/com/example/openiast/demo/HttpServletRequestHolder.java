package com.example.openiast.demo;

import java.io.PrintWriter;
import javax.servlet.ServletResponse;

/** A tiny holder so the XSS writing method takes an object a rule can name, not a container type. */
final class HttpServletRequestHolder {

  private final PrintWriter writer;

  private HttpServletRequestHolder(PrintWriter writer) {
    this.writer = writer;
  }

  PrintWriter getWriter() {
    return writer;
  }

  static HttpServletRequestHolder of(ServletResponse response) throws java.io.IOException {
    return new HttpServletRequestHolder(response.getWriter());
  }
}
