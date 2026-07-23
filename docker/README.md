# FEX local docker stack

Runs the whole FEX stack (apihub + datamover + both frontends + Postgres +
Mongo) on one host, plus a **Keycloak + OpenLDAP** that stand in for Nexus DA
so you can exercise the real OIDC login flow locally.

This is a **dev/demo** stack, not a production topology. App source is not
copied into `docker/` — the images `COPY` it straight from the `VM*/` trees
(build context is the repo root), so there's one copy of every source file.

## What talks to what

- **Internal users** sign in at the internal portal via **SSO**: browser →
  Keycloak → (Keycloak federates OpenLDAP) → back to the apihub, which
  validates the id_token in-process (Authlib) and reads identity + roles from
  the **token claims** (`preferred_username`, `groups`, `uidNumber`,
  `gidNumber`). **The app makes no direct AD/LDAP connection** — the directory
  is only reachable behind Keycloak.
- **3P users** sign in at the external portal with a password, checked against
  the local Postgres `users` table.
- Downloads/uploads go through the datamover, gated by the apihub's
  `auth_request` token check — unchanged from the VM deployment.

## Prerequisites

- Docker + Docker Compose v2.
- Generate secrets and TLS certs once (both write to gitignored locations):

```bash
cd docker
./gen-secrets.sh              # writes docker/.env with fresh random secrets
./certs/gen-certs.sh          # writes docker/certs/out/<svc>/{server.crt,key,ca.crt}
```

## Run

```bash
docker compose up -d --build
docker compose ps             # wait for everything to be healthy
```

Ports (defaults; override in `.env`):

| URL | What |
|---|---|
| https://localhost:9443 | internal portal (SSO) |
| https://localhost:9444 | external / 3P portal |
| https://localhost:9445 | datamover (download URLs point here) |
| http://localhost:8080  | Keycloak |

The frontends and datamover use a self-signed CA, so your browser will warn on
first visit — accept it for `localhost`.

## Try it

- **SSO login (internal):** open https://localhost:9443 → **Login with SSO** →
  sign in as `bouchmel` / `fexdemo`. You land in the portal as `VCC_USER`
  (role derived from the token's group/uid/gid — check `docker compose logs
  apihub`, there is no LDAP call). "My Files" lists `bouchmel_dir` (indexed
  into Mongo by `fex-sync`). Create a share link and download it.
- **Password login (3P):** open https://localhost:9444 → `3puser` / `fexdemo`
  (local Postgres). 3P can request access but not self-serve.

Seeded demo users (password `fexdemo` everywhere): `bouchmel` (VCC_USER),
`elhosni` (ZA_USER), `3puser` (3P_USER). The internal users live in OpenLDAP
(so Keycloak can authenticate them) and also have a Postgres row as a password
fallback; `3puser` is Postgres-only.

## Notes / not-for-prod

- **Lustre** can't be mounted in a container, so `/mnt/remote_tmp` is a seeded
  named volume (`lustre-seed`) shared by the apihub-adjacent services.
- **Split-horizon:** the apihub is a container, so it can't reach Keycloak at
  `localhost:8080`. It therefore uses *manual* OIDC endpoints — authorize at
  `localhost:8080` (for the browser), token/JWKS at `keycloak:8080` (its own
  backchannel) — while `iss` stays `localhost:8080` (`KC_HOSTNAME` +
  `KC_HOSTNAME_BACKCHANNEL_DYNAMIC`).
- The apihub app port is **not** published; reach it only through a frontend
  (this is what makes the `X-Source` portal header trustworthy).
- MongoDB's SSPL licence is a production concern; it's fine for local dev.
- Real Nexus DA must be configured to emit `groups`/`uidNumber`/`gidNumber`
  claims for the token-based role resolution to work in prod.

## Reset

```bash
docker compose down -v        # also wipes pgdata/mongodata/lustre/ldap volumes
```
