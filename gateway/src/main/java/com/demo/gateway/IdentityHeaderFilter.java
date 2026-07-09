package com.demo.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;

/**
 * Injects the authenticated identity into request headers before the request is
 * proxied to the backend (9090). This is the equivalent of the header the vendor
 * app expects behind port 9443.
 *
 * Two things this filter guarantees:
 *   1. It STRIPS any inbound X-Auth-* headers first, so a client cannot forge an
 *      identity by sending those headers itself.
 *   2. It sets them only from the validated OIDC token in the security context.
 */
@Component
public class IdentityHeaderFilter implements GlobalFilter, Ordered {

    private static final Logger LOG = LoggerFactory.getLogger(IdentityHeaderFilter.class);

    public static final String SUB_HEADER  = "X-Auth-Sub";
    public static final String OID_HEADER  = "X-Auth-Oid";
    public static final String NAME_HEADER = "X-Auth-Name";
    public static final String MAIL_HEADER = "X-Auth-Email";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        return exchange.getPrincipal()
            .filter(p -> p instanceof org.springframework.security.authentication.AbstractAuthenticationToken)
            .cast(org.springframework.security.authentication.AbstractAuthenticationToken.class)
            .map(auth -> auth.getPrincipal())
            .filter(principal -> principal instanceof OidcUser)
            .cast(OidcUser.class)
            .map(oidcUser -> mutateWithIdentity(exchange, oidcUser))
            .defaultIfEmpty(stripIdentity(exchange))
            .flatMap(chain::filter);
    }

    private ServerWebExchange mutateWithIdentity(ServerWebExchange exchange, OidcUser user) {
        // 'sub' is the pairwise subject (unique per app registration).
        // 'oid' is the stable per-user object id across apps in the tenant.
        LOG.info("user {}", user);
        String sub   = user.getSubject();
        String oid   = asString(user.getClaim("oid"));
        String name  = user.getFullName() != null ? user.getFullName() : asString(user.getClaim("name"));
        LOG.info("user name {}", name);
        String email = firstNonNull(
                user.getEmail(),
                asString(user.getClaim("preferred_username")),
                asString(user.getClaim("email")));

        Consumer<org.springframework.http.HttpHeaders> headers = h -> {
            // strip any client-supplied values first
            h.remove(SUB_HEADER);
            h.remove(OID_HEADER);
            h.remove(NAME_HEADER);
            h.remove(MAIL_HEADER);
            // sub/oid are ASCII and safe to pass raw. Name (and potentially email/
            // preferred_username) can contain non-ASCII, e.g. Chinese characters,
            // which HTTP headers (ISO-8859-1) cannot carry — so UTF-8 percent-encode
            // them here and decode on the backend.
            if (sub   != null) h.set(SUB_HEADER, sub);
            if (oid   != null) h.set(OID_HEADER, oid);
            if (name  != null) h.set(NAME_HEADER, enc(name));
            if (email != null) h.set(MAIL_HEADER, enc(email));
        };

        ServerHttpRequest request = exchange.getRequest().mutate().headers(headers).build();
        return exchange.mutate().request(request).build();
    }

    /** Defensive: even if somehow unauthenticated, never let forged headers through. */
    private ServerWebExchange stripIdentity(ServerWebExchange exchange) {
        ServerHttpRequest request = exchange.getRequest().mutate().headers(h -> {
            h.remove(SUB_HEADER);
            h.remove(OID_HEADER);
            h.remove(NAME_HEADER);
            h.remove(MAIL_HEADER);
        }).build();
        return exchange.mutate().request(request).build();
    }

    /** UTF-8 percent-encode so non-ASCII (e.g. Chinese) survives the HTTP header. */
    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String asString(Object o) {
        return o == null ? null : o.toString();
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) return v;
        }
        return null;
    }

    @Override
    public int getOrder() {
        // Run after security has populated the principal, before the routing/proxy step.
        return 10000;
    }
}
