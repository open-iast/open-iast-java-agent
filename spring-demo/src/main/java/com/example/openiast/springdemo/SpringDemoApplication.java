package com.example.openiast.springdemo;

import java.lang.reflect.InvocationTargetException;
import java.util.Set;
import javax.servlet.ServletContainerInitializer;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

/**
 * A real Spring MVC application on an embedded Tomcat: the container discovers {@link
 * SpringAppInitializer} the same way a production container does, and that initializer installs
 * Spring's own {@link org.springframework.web.servlet.DispatcherServlet}.
 *
 * <p>The alternative — constructing the dispatcher here — needs a {@link
 * org.springframework.web.context.WebApplicationContext} the caller owns; letting the container
 * run Spring's initializer is fewer moving parts and closer to a deployed application, which is
 * what makes this fixture evidence rather than a mock.
 *
 * <p>The Tomcat context must be able to load the initializer class, so the class loader that
 * built the embedded container is attached to it, and {@code SpringServletContainerInitializer}
 * is looked up from the same class path Spring shipped on. A missing one here means the fixture
 * assembled its own context wrong; the exception says so rather than a silent 404.
 *
 * <p>The port is {@code demo.port} (default 18081), the same system property the servlet demo
 * reads, so one launcher can start either.
 */
public final class SpringDemoApplication {

    private SpringDemoApplication() {}

    /** Spring's own initializer; the container's servlet 3.0 discovery entry point. */
    private static final String SPRING_INITIALIZER =
        "org.springframework.web.SpringServletContainerInitializer";

    public static void main(String[] args) throws Exception {
        OrdersDao.bootstrap();

        int port = Integer.parseInt(System.getProperty("demo.port", "18081"));

        Tomcat tomcat = new Tomcat();
        tomcat.setPort(port);
        tomcat.getConnector(); // creates the default connector; without it Tomcat never binds

        Context context = tomcat.addContext("", System.getProperty("java.io.tmpdir"));
        // Tomcat's webapp class loader must see the application classes. The loader that started
        // this JVM already has them (the fixture runs from a class path, not a WAR), so attaching
        // it is the whole wiring.
        context.setParentClassLoader(SpringDemoApplication.class.getClassLoader());
        installSpringInitializer(context);

        tomcat.start();
        System.out.println("open-iast spring demo listening on http://127.0.0.1:" + port + "/orders/ping");
        tomcat.getServer().await();
    }

    /**
     * Registers Spring's {@code SpringServletContainerInitializer} on the context directly.
     *
     * <p>Tomcat discovers initializers through the app's {@code ServletContainerInitializer} service
     * file, which a flat class path does not provide; registering the class here is the same
     * selection Spring's own WAR deployment performs. The initializer then hands over the real
     * {@link SpringAppInitializer}, and that one registers the dispatcher.
     */
    private static void installSpringInitializer(Context context) throws ServletException {
        ClassLoader loader = SpringDemoApplication.class.getClassLoader();
        try {
            Class<?> initializerType = Class.forName(SPRING_INITIALIZER, true, loader);
            ServletContainerInitializer initializer =
                (ServletContainerInitializer) initializerType.getDeclaredConstructor().newInstance();
            Set<Class<?>> handoff = new java.util.HashSet<>();
            handoff.add(SpringAppInitializer.class);
            context.addServletContainerInitializer(initializer, handoff);
        } catch (ClassNotFoundException | InstantiationException | IllegalAccessException
                 | NoSuchMethodException | InvocationTargetException e) {
            throw new ServletException(
                "the Spring fixture cannot find " + SPRING_INITIALIZER
                    + " on its class path; Spring MVC is not correctly assembled", e);
        }
    }
}
