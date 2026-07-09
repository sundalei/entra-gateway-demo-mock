# Mock Entra demo — gateway + backend + local OIDC provider

Same architecture as the real-Entra demo, but the identity provider is a **local
mock** (Spring Authorization Server) instead of Microsoft Entra ID. Nothing here
touches company config or the internet — perfect for demoing to the team.

```
Browser ──8080──▶ Gateway ──────────────▶ 9090 Backend (shows the user)
                     │  OIDC auth-code flow
                     ▼
                  9000 Mock IdP (fake Entra: login page, issues OIDC tokens)
```

Three Spring Boot apps, all local, no Docker:

| App        | Port | Role                                                        |
|------------|------|-------------------------------------------------------------|
| `mock-idp` | 9000 | Stands in for Entra: login page + OIDC token/JWKS/userinfo  |
| `gateway`  | 8080 | Spring Cloud Gateway + Spring Security OIDC, injects headers |
| `backend`  | 9090 | Trusts the injected `X-Auth-*` headers, renders the user     |

The gateway and backend code are **identical** to the real-Entra project — only the
gateway's `application.yml` differs (it points at `http://localhost:9000` with static
demo credentials instead of Entra). That's the whole point: swapping the IdP is a
config change, not a code change.

## Prerequisites

- Java 17+
- Maven 3.8+

(No Entra tenant, no secrets, no Docker.)

## Run it — three terminals

Start the mock IdP first, then the backend, then the gateway.

```bash
# terminal 1 — mock identity provider
cd mock-idp && mvn spring-boot:run

# terminal 2 — backend
cd backend && mvn spring-boot:run

# terminal 3 — gateway
cd gateway && mvn spring-boot:run
```

## Demo it

1. Open <http://localhost:8080/>.
2. The gateway redirects you to the mock IdP's login page (port 9000).
3. Sign in with one of the demo users below.
4. You land on the backend page showing **name, email, oid, sub** — pulled from the
   headers the gateway injected from the token the mock issued.

### Demo users

| Username | Password   | Name (display)   | Why                                            |
|----------|------------|------------------|------------------------------------------------|
| `alice`  | `password` | Alice Anderson   | Plain ASCII — the baseline case                |
| `zhang`  | `password` | 张伟             | **Non-ASCII name** — proves the UTF-8 header fix |

> Sign in as **zhang** to show the Chinese name rendering correctly end-to-end. The
> gateway UTF-8 percent-encodes the name into the header and the backend decodes it.
> If you reverted that fix, this user would show `? ??`.

To add or change users, edit `mock-idp/.../DemoUsers.java` — one map drives both the
login accounts and the token claims.

## How this maps to the real-Entra project

| Mock demo                          | Real project (`../entra-gateway-demo`)          |
|------------------------------------|-------------------------------------------------|
| `mock-idp` on 9000                 | Microsoft Entra ID (`login.microsoftonline.com`)|
| `issuer-uri: http://localhost:9000`| `.../<tenant-id>/v2.0`                            |
| client `demo-gateway` / `demo-secret` | your app registration's client id + secret   |
| `DemoUsers.java`                   | your real directory users                        |

To go from this demo to real Entra: point the gateway's `issuer-uri` at your tenant
and swap in the real client id/secret. Gateway and backend code stay the same.

## Notes

- The mock uses `{noop}` (plain-text) passwords and no consent screen — demo only.
- The mock generates a fresh RSA signing key on each startup; tokens don't survive a
  restart, which is fine for a demo.
- `sub` here is the username; `oid` is a fixed demo UUID per user. In real Entra,
  `sub` is pairwise per app and `oid` is the directory object id.
