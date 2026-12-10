package com.github.java.sec.openiast.collector;

import com.github.cc11001100.weavergirl.api.context.ThreadContext;
import com.github.cc11001100.weavergirl.api.interceptor.Interceptor;
import com.github.cc11001100.weavergirl.api.interceptor.MethodInvocation;
import java.lang.reflect.Method;

/**
 * Records, on the request thread, the route the current request entered through
 * ({@code "GET /orders/42"}), so the collector can attach each finding to the endpoint that
 * carried it rather than to an arbitrary route of the batch.
 *
 * <p>It sits on {@code HttpServlet.service} — the single point every servlet-dispatched request
 * (Spring MVC included) passes through — and writes two thread-local values via the base's
 * {@link ThreadContext}. The collector reads them back when it emits a finding; both are
 * cleared in {@code afterFinally} so a pooled thread never carries the previous request's
 * route into the next one.
 *
 * <p>The servlet request is read reflectively ({@code getMethod}/{@code getRequestURI}) so this
 * class needs neither {@code javax} nor {@code jakarta} servlet on its compile classpath.
 */
final class RequestRouteInterceptor implements Interceptor {

  /** ThreadContext keys, shared with the collector's emit path by convention. */
  static final String KEY_METHOD = "openiast.requestMethod";
  static final String KEY_URI = "openiast.requestUri";
  static final String KEY_CLIENT_IP = "openiast.clientIp";

  /**
   * The servlet container calls {@code service(ServletRequest, ServletResponse)}; the argument
   * is the {@code HttpServletRequest}. Only that two-argument overload is inspected.
   */
  @Override
  public void before(MethodInvocation invocation) {
    try {
      Object[] args = invocation.getArguments();
      if (args == null || args.length < 2) {
        return;
      }
      Object request = args[0];
      if (request == null) {
        return;
      }
      String method = readString(request, "getMethod");
      String uri = readString(request, "getRequestURI");
      if (uri != null && !uri.isEmpty()) {
        ThreadContext.put(KEY_URI, uri);
      }
      if (method != null && !method.isEmpty()) {
        ThreadContext.put(KEY_METHOD, method);
      }
      // The client address as the container sees it. X-Forwarded-For is trusted only when the
      // container already resolved it (many do not); reading it here is best-effort and never
      // used for security decisions, only as a triage hint.
      String remote = readString(request, "getRemoteAddr");
      String forwarded = readString(request, "getHeader", "X-Forwarded-For");
      String ip = (forwarded != null && !forwarded.trim().isEmpty())
          ? forwarded.split(",")[0].trim()
          : remote;
      if (ip != null && !ip.isEmpty()) {
        ThreadContext.put(KEY_CLIENT_IP, ip);
      }
    } catch (Throwable ignored) {
      // Recording the route is best-effort and must never disturb the request.
    }
  }

  @Override
  public void afterFinally(MethodInvocation invocation) {
    // A pooled worker thread is reused; the next request must not inherit this one's route.
    ThreadContext.remove(KEY_URI);
    ThreadContext.remove(KEY_METHOD);
    ThreadContext.remove(KEY_CLIENT_IP);
  }

  private static String readString(Object target, String methodName, String... args) {
    try {
      Method method = args.length == 0
          ? target.getClass().getMethod(methodName)
          : target.getClass().getMethod(methodName, String.class);
      Object value = method.invoke(target, args);
      return value == null ? null : value.toString();
    } catch (Throwable ignored) {
      return null;
    }
  }
}
