package com.demo.backend;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/**
 * This mimics the vendor app: it does NOT do OAuth itself.
 * It simply trusts the identity headers injected by the upstream gateway,
 * exactly like the vendor app trusts the header behind port 9443.
 *
 * SECURITY: in a real deployment this port must ONLY be reachable from the
 * gateway. Anyone able to hit it directly could forge these headers.
 */
@RestController
public class UserController {

    private static final String SUB_HEADER  = "X-Auth-Sub";
    private static final String OID_HEADER  = "X-Auth-Oid";
    private static final String NAME_HEADER = "X-Auth-Name";
    private static final String MAIL_HEADER = "X-Auth-Email";

    @GetMapping(value = "/", produces = MediaType.TEXT_HTML_VALUE)
    public String home(
            @RequestHeader(value = SUB_HEADER,  required = false) String sub,
            @RequestHeader(value = OID_HEADER,  required = false) String oid,
            @RequestHeader(value = NAME_HEADER, required = false) String name,
            @RequestHeader(value = MAIL_HEADER, required = false) String email) {

        if (sub == null && oid == null) {
            return """
                <html><body style="font-family:sans-serif;padding:2rem">
                <h1>Backend (port 9090)</h1>
                <p style="color:#b00">No identity header present.</p>
                <p>You reached this app directly instead of through the gateway on 8080.</p>
                </body></html>
                """;
        }

        return """
            <html><body style="font-family:sans-serif;padding:2rem">
            <h1>Backend (port 9090)</h1>
            <p>Authenticated via headers injected by the gateway:</p>
            <table cellpadding="6" style="border-collapse:collapse">
              <tr><td><b>Name</b></td><td>%s</td></tr>
              <tr><td><b>Email</b></td><td>%s</td></tr>
              <tr><td><b>oid</b></td><td><code>%s</code></td></tr>
              <tr><td><b>sub</b></td><td><code>%s</code></td></tr>
            </table>
            </body></html>
            """.formatted(
                esc(dec(name)), esc(dec(email)), esc(oid), esc(sub));
    }

    /** Reverse the gateway's UTF-8 percent-encoding so non-ASCII renders correctly. */
    private static String dec(String s) {
        return s == null ? null : URLDecoder.decode(s, StandardCharsets.UTF_8);
    }

    private static String esc(String s) {
        if (s == null) return "(none)";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
