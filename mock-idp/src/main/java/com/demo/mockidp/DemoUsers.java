package com.demo.mockidp;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The fake directory. One place that defines who can log in and what claims their
 * token carries. Both the login (UserDetailsService) and the token/userinfo claims
 * are driven from here so they never drift apart.
 *
 * 'zhang' has a Chinese display name on purpose — use it to demo that the gateway's
 * UTF-8 header encoding carries non-ASCII names correctly to the backend.
 */
public final class DemoUsers {

    public record DemoUser(String username, String password,
                           String name, String email, String oid) {}

    public static final Map<String, DemoUser> MAP = new LinkedHashMap<>();

    static {
        add(new DemoUser("alice", "password",
                "Alice Anderson", "alice@example.com",
                "11111111-1111-1111-1111-111111111111"));
        add(new DemoUser("zhang", "password",
                "张伟", "zhang.wei@example.com",
                "22222222-2222-2222-2222-222222222222"));
    }

    private static void add(DemoUser u) {
        MAP.put(u.username(), u);
    }

    private DemoUsers() {}
}
