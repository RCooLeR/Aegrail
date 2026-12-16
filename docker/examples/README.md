# Docker Examples

These files are examples for packaging Aegrail. They are intentionally generic:
do not put real customer paths, domains, database DSNs, node secrets, Hub
secrets, or queue/state data in Git.

The root `.dockerignore` excludes `.aegrail/`, `data/`, local env files,
dashboard dependencies/build output, and other runtime files from Docker build
contexts.

## Hub

The Hub example builds:

- the React dashboard into `/app/dashboard`
- the standalone Hub binary into `/usr/local/bin/aegrail-hub`
- migrations into `/app/migrations`
- the Debian 13 distroless CA bundle used for HTTPS notification providers such
  as FCM

Prepare local env:

```powershell
Copy-Item docker\examples\.env.hub.example docker\examples\.env.hub
```

Generate a Hub wire key:

```powershell
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml build hub
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml run --rm --no-deps hub wire keygen
```

Copy the generated private key into `.env.hub`, set a strong
`AEGRAIL_HUB_USER_SECRET`, and replace the database and Redis password
placeholders. The example builds `AEGRAIL_DATABASE_URL` from the database
password, so use a URL-safe password or URL-encode special characters.
Set `AEGRAIL_HUB_PUBLIC_URL` to the URL operators will use in a browser; email
and push notifications use it for issue links, and Sign in with Google builds its
callback from it.

For a new Hub, set `AEGRAIL_HUB_SETUP_TOKEN` in `.env.hub` to a separate random
value of at least 32 characters. Enter it on the dashboard to create the first
owner, then remove it from the environment. Existing accounts do not need it.
For Sign in with Google, create a Google OAuth client (Web application, redirect
URI `<AEGRAIL_HUB_PUBLIC_URL>/auth/oauth/google/callback`, scope `openid`), put
the client secret and the client file in a directory next to the compose file
(for example `oidc/google-client-secret` and `oidc/oidc.json`, see
[Hub Install](../../docs/hub/install.md)), uncomment the `oidc` volume in
`hub.compose.yaml` and set `AEGRAIL_HUB_OIDC_CONFIG_FILE=/etc/aegrail/oidc/oidc.json`
in `.env.hub`.

If an edge proxy routes by path, forward `/auth/oauth/google/callback` as well as
`/api/v1/federation/*` to the Hub. The Google callback redirects to the existing federation
completion route; the attempt cookie remains host-only and scoped to `/api/v1/federation`.

Optional browser push keys can be generated with:

```powershell
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml run --rm --no-deps hub notifications vapid-keys
```

Browser push delivery is best-effort. If FCM/APNs/web-push delivery fails, Hub
keeps saved findings and correlation workers continue; fix the notification
provider or CA bundle separately.

Optional Mailjet email notifications use
`AEGRAIL_NOTIFICATION_EMAIL_USERNAME` for the Mailjet API key and
`AEGRAIL_NOTIFICATION_EMAIL_PASSWORD` for the Mailjet secret key.

Run migrations and start Hub:

```powershell
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml build --pull hub
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml pull postgres18 redis
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml up -d --wait postgres18 redis
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml run --rm --no-deps hub-migrate
docker compose --env-file docker/examples/.env.hub -f docker/examples/hub.compose.yaml up -d --no-build hub
```

This order also applies to upgrades: it recreates PostgreSQL with the new image
before running extension migrations, so the matching pgvector update scripts
are available. Hub checks migration state during startup. If it refuses to
start because the database is behind the image, rerun `hub-migrate` with the
same image and then start Hub again.

The example Hub container uses the binary `healthcheck` command, so it works in
the distroless image without `/bin/sh` or `curl`.

PostgreSQL 18 stores its data in a major-version-specific directory and expects
the volume at `/var/lib/postgresql`; this example follows that layout. Before
recreating a deployment made with an older example that mounted
`/var/lib/postgresql/data`, back up the database and verify its active `PGDATA`.
Changing the mount target does not migrate an existing volume automatically.

Hub listens on `http://127.0.0.1:8787` by default. Set `AEGRAIL_HTTP_BIND=0.0.0.0`
only when a trusted reverse proxy or firewall is in front of it. Put HTTPS or a
private reverse proxy in front of Hub before accepting non-local Agent traffic.

## Agent

Create a node in Hub first. Hub returns `node_id`, `node_secret`,
`hub_public_key`, and a sample config. Copy those values into the Agent env and
YAML files.

Prepare local env/config:

```powershell
Copy-Item docker\examples\.env.agent.example docker\examples\.env.agent
Copy-Item docker\examples\agent.yaml.example docker\examples\agent.yaml
```

Edit:

- `.env.agent`: node secret, PII key, read-only database DSNs, mounted host paths
- `agent.yaml`: Hub URL, Hub public key, identity slugs, site root, logs, URLs

Run the initial baseline:

```powershell
docker compose --env-file docker/examples/.env.agent -f docker/examples/agent.compose.yaml run --rm agent run --config /etc/aegrail/agent.yaml --once --bootstrap --discard-pending
```

Start continuous monitoring:

```powershell
docker compose --env-file docker/examples/.env.agent -f docker/examples/agent.compose.yaml up -d agent
```

The Agent container should mount site files and logs read-only. Queue and state
live in the `agent-state` Docker volume and should be treated as sensitive
runtime data.

The Compose example sets `init: true` so Docker runs a tiny init process inside
the Agent container. Keep that enabled for rendered browser crawls; Chromium can
spawn helper processes, and a container without an init process can accumulate
`chromium` or `chrome_crashpad` zombies. The generic example image does not
include Chrome, so the example YAML uses non-rendered crawling by default. Use
`rendered: true` only with a Chrome-capable image or a valid
`AEGRAIL_BROWSER_CHROME_PATH`.
