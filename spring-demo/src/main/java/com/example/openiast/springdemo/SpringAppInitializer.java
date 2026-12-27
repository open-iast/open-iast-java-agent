package com.example.openiast.springdemo;

import javax.servlet.ServletContext;
import javax.servlet.ServletRegistration;
import org.springframework.web.WebApplicationInitializer;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;

/**
 * The standard servlet-3.0 way to bring up Spring MVC without Spring Boot: the container hands
 * this initializer the {@link ServletContext} at start-up, and the initializer registers the
 * dispatcher. This is the same callback path a production WAR application takes (the container
 * discovers {@link WebApplicationInitializer}s through Spring's {@code
 * SpringServletContainerInitializer}), so the fixture's dispatch is the real one.
 */
public class SpringAppInitializer implements WebApplicationInitializer {

    @Override
    public void onStartup(ServletContext servletContext) {
        AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
        context.register(SpringAppConfig.class);
        context.setServletContext(servletContext);

        DispatcherServlet dispatcher = new DispatcherServlet(context);
        ServletRegistration.Dynamic registration = servletContext.addServlet("dispatcher", dispatcher);
        registration.setLoadOnStartup(1);
        registration.addMapping("/");
    }
}
