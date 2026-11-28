package com.example.openiast.demo;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletResponse;

/** The XSS sink the demo's rule points at: writes attacker text to the response unchanged. */
public final class ResponseWriterBean extends HttpServlet {

  private static final long serialVersionUID = 1L;

  /**
   * Writes {@code text} to the response. The IAST {@code xss} rule names this class and method, so
   * the product's sensor checks {@code text} before the response body is written.
   */
  public void write(HttpServletResponse response, String text) {
    try {
      HttpServletRequestHolder.of(response).getWriter().print(text);
    } catch (java.io.IOException e) {
      throw new IllegalStateException(e);
    }
  }
}
