package com.demo.gateway;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    /**
     * Every request must be authenticated. Unauthenticated users are redirected
     * to Entra ID via the authorization-code flow (oauth2Login). Once logged in,
     * the request continues through the gateway filters to the backend.
     */
    @Bean
    public SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http) {
        http
            .authorizeExchange(ex -> ex.anyExchange().authenticated())
            .oauth2Login(Customizer.withDefaults())
            // CSRF disabled here only to keep the demo simple. In production,
            // keep CSRF protection and configure it for your flows.
            .csrf(ServerHttpSecurity.CsrfSpec::disable);
        return http.build();
    }
}
