package com.example.openiast.demo;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

/** Boots the deliberately vulnerable demo on the port given by {@code demo.port} (default 18080). */
public final class DemoApplication {

  private DemoApplication() {}

  public static void main(String[] args) throws Exception {
    Database.bootstrap();
    int port = Integer.parseInt(System.getProperty("demo.port", "18080"));

    Server server = new Server();
    ServerConnector connector = new ServerConnector(server);
    connector.setPort(port);
    server.addConnector(connector);

    ServletContextHandler context = new ServletContextHandler(ServletContextHandler.SESSIONS);
    context.setContextPath("/");
    // One vulnerable servlet mounted at the root; its own service() dispatches by path.
    context.addServlet(new ServletHolder(new VulnerableServlet()), "/*");
    server.setHandler(context);
    server.start();
    System.out.println("open-iast demo listening on http://127.0.0.1:" + port + "/search");
    server.join();
  }
}
