package com.example.openiast.springdemo;

import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * The minimal Spring MVC wiring: component scanning picks up the controller, {@code @EnableWebMvc}
 * installs the annotation handler mapping and the argument resolvers. A production application
 * would normally get both from Spring Boot's auto-configuration; using them directly keeps this
 * fixture off a Spring Boot dependency the product does not ship against.
 */
@Configuration
@EnableWebMvc
@ComponentScan(basePackageClasses = OrdersController.class)
public class SpringAppConfig implements WebMvcConfigurer {
}
