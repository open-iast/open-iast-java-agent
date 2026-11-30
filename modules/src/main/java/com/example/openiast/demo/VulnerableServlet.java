package com.example.openiast.demo;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * The vulnerable servlet. It overrides {@link HttpServlet#service(HttpServletRequest,
 * HttpServletResponse)} explicitly, because the base's servlet plugin opens the taint scope on
 * {@code service} and {@code doFilter}; a class that only implements {@code doGet} needs the
 * container's inherited {@code service} to be the woven one, which an embedded container may not
 * route through.
 */
public final class VulnerableServlet extends HttpServlet {

  private static final long serialVersionUID = 1L;

  @Override
  public void service(HttpServletRequest request, HttpServletResponse response)
      throws ServletException, IOException {
    String path = request.getPathInfo();
    if (path == null) {
      path = "/";
    }
    response.setContentType("text/plain;charset=UTF-8");
    java.io.PrintWriter out = response.getWriter();
    // The demo identifies a caller by a "uid" cookie so IDOR can correlate identity vs resource.
    // A request may set it with ?uid=alice (stored as a cookie) or carry it from a prior request.
    String uidParam = request.getParameter("uid");
    if (uidParam != null && !uidParam.isEmpty()) {
      response.addCookie(new javax.servlet.http.Cookie("uid", uidParam));
    }
    try {
      if ("/search".equals(path)) {
        String q = request.getParameter("q");
        // SQL injection: the parameter is concatenated into the statement. The base's JDBC plugin
        // observes the statement; the parameter was tainted by the base's servlet capture.
        out.print("search result:\n" + Database.findUser(q == null ? "" : q));
        return;
      }
      if ("/greet".equals(path)) {
        String name = request.getParameter("name");
        // XSS: attacker text goes to the response writer unchanged. The product's xss rule names
        // ResponseWriterBean.write, so the sensor checks its text argument before the body runs.
        new ResponseWriterBean().write(response, "hello, " + name + "!");
        return;
      }
      if ("/exec".equals(path)) {
        String cmd = request.getParameter("cmd");
        // Command injection: attacker text becomes a process argument. The base's taint advice
        // observes Runtime.exec / ProcessBuilder.start.
        Process process = Runtime.getRuntime().exec(new String[] {"/bin/echo", cmd == null ? "" : cmd});
        process.waitFor();
        out.print("ran: " + cmd);
        return;
      }
      if ("/search-by-name".equals(path)) {
        String name = request.getParameter("name");
        // The parameter goes through UserMapper.toDisplayName (a fresh object the base's JDK
        // engine cannot follow), then into a SQL statement. The propagator rule carries the taint
        // across the mapper, so the SQL sink still sees it.
        String display = UserMapper.toDisplayName(name == null ? "" : name);
        out.print("user:\n" + Database.findUser(display));
        return;
      }
      if ("/svc-a".equals(path)) {
        // Service A: receives the attacker's value, has NO sink of its own. It forwards the taint
        // summary (via the product's header) on a fresh HTTP call to /svc-b, whose parameter is a
        // clean constant this process chose — so the only way B can fire is the header carrying A's
        // taint. This is a real cross-service flow: two servlet requests, two taint scopes.
        String name = request.getParameter("name");
        CrossServiceClient.callB(request, response);
        return;
      }
      if ("/svc-b".equals(path)) {
        // Service B: parameter "id" is attacker-controlled upstream, but here it is just what the
        // header marked. Its SQL sink fires only if the cross-service taint survived the hop.
        String id = request.getParameter("id");
        out.print("b-result:\n" + Database.findUser(id == null ? "" : id));
        return;
      }
      if ("/order".equals(path)) {
        // IDOR: an object id straight from the request fetches an order, and nothing checked that
        // the caller owns it. The idor rule names OrderDao.findById; no authorizer ran, so it fires.
        String id = request.getParameter("id");
        out.print(OrderDao.findById(id == null ? "" : id));
        return;
      }
      if ("/order-checked".equals(path)) {
        // The same object access, but the request first checks ownership. An authorizer rule names
        // OwnershipGuard.checkOwner, so the idor rule sees the check and does not fire.
        String id = request.getParameter("id");
        OwnershipGuard.checkOwner(id);
        out.print(OrderDao.findById(id == null ? "" : id));
        return;
      }
      if ("/file".equals(path)) {
        String name = request.getParameter("name");
        // Path traversal: the path is temp-dir + attacker text. The rule names FileReaderBean.read,
        // and the product's check fires only when the taint reaches the end of the path.
        out.print("file:\n" + FileReaderBean.read(name == null ? "" : name));
        return;
      }
      if ("/redirect".equals(path)) {
        String to = request.getParameter("to");
        // Open redirect: the browser is sent to an attacker-chosen URL. A relative target is not
        // exploitable, so the rule reports only absolute/scheme-relative `to`.
        new RedirectBean().redirect(response, to == null ? "" : to);
        return;
      }
      if ("/ssrf".equals(path)) {
        String url = request.getParameter("url");
        // SSRF: the server fetches an attacker-chosen URL. The check fires when the URL's host is
        // inside the tainted slice — the attacker picks where the server connects.
        out.print("ssrf:\n" + OutboundHttpBean.fetch(url == null ? "" : url));
        return;
      }
      if ("/format".equals(path)) {
        String name = request.getParameter("name");
        // The value is rendered through String.format before it reaches the SQL sink: the
        // deformation boundary. Its mark must survive format() for the finding to appear.
        out.print("format:\n" + Database.findUser(Formatter.query(name == null ? "" : name)));
        return;
      }
      if ("/split".equals(path)) {
        String name = request.getParameter("name");
        // split() scatters slices across pieces; the first piece must stay tainted.
        out.print("split:\n" + Database.findUser(Formatter.firstToken(name == null ? "" : name)));
        return;
      }
      if ("/safe-greet".equals(path)) {
        String name = request.getParameter("name");
        // The same data reaches the same XSS sink, but through Encoder.escapeHtml, which the rule
        // pack declares a sanitiser. The base clears the mark on the encoder's return value, so
        // the value arriving at write() is clean and no finding is produced.
        String encoded = Encoder.escapeHtml("hello, " + name + "!");
        new ResponseWriterBean().write(response, encoded);
        return;
      }
      out.print("GET /search?q=admin' OR '1'='1\nGET /greet?name=<script>x</script>\nGET /exec?cmd=hi\nGET /safe-greet?name=<script>x</script>  (encoded, no finding)\n");
    } catch (Exception e) {
      response.setStatus(500);
      out.print("error: " + e);
    } finally {
      out.flush();
    }
  }

}
