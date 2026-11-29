package com.example.openiast.demo;

import java.net.HttpURLConnection;
import java.net.URL;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * The outbound half of the cross-service demo: it reads the taint summary the product published
 * as a request attribute (the app can read a request attribute even though it cannot see the
 * product's classes across the plugin class-loader boundary) and forwards it on a fresh HTTP call
 * to service B with a clean, locally-chosen parameter. B can only see taint through the header.
 */
final class CrossServiceClient {

  /** The request attribute the product writes its outbound taint summary into. */
  static final String TAINT_ATTRIBUTE = "openiast.taint";

  /** The header that carries the summary over the wire. */
  static final String TAINT_HEADER = "x-open-iast-taint";

  private CrossServiceClient() {}

  static void callB(HttpServletRequest request, HttpServletResponse response) throws java.io.IOException {
    int port = Integer.parseInt(System.getProperty("demo.port", "18080"));
    HttpURLConnection connection =
        (HttpURLConnection) new URL("http://127.0.0.1:" + port + "/svc-b?id=clean-local-id").openConnection();
    connection.setRequestMethod("GET");
    Object summary = request.getAttribute(TAINT_ATTRIBUTE);
    if (summary != null) {
      connection.setRequestProperty(TAINT_HEADER, String.valueOf(summary));
      response.getWriter().print("svc-a forwarded, taint=" + summary);
    } else {
      response.getWriter().print("svc-a forwarded, no taint attribute");
    }
    int code = connection.getResponseCode();
    response.getWriter().print(" (status " + code + ")");
  }
}
