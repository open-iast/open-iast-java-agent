package com.example.openiast.demo;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * A redirect whose destination is built from attacker text. The {@code redirect} rule names
 * {@link #redirect}; the product's value-level check fires only for an absolute or scheme-relative
 * target, which is what makes an open redirect exploitable.
 */
public final class RedirectBean extends HttpServlet {

  private static final long serialVersionUID = 1L;

  public void redirect(HttpServletResponse response, String location) throws IOException {
    response.sendRedirect(location);
  }
}
