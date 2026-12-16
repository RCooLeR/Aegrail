# Hub Dashboard API

Dashboard APIs are served by the Hub under `/api/v1`. Dashboard routes require a Hub user session that is dashboard-ready (see below) and an access level.

## Dashboard Protocol V1

The browser dashboard speaks `aegrail.dashboard.v1`.

Sign-in uses the API every RCooLeR app answers, so web-kit's `@rcooler/react-signin`
(`SignInCard`, `SecurityPanel`) works unchanged. Passwords are argon2id, session tokens are stored
only as SHA-256 digests, and authenticator codes are standard TOTP (all from kit `webauth`).

Session flow:

1. While no account exists, `GET /api/v1/session` answers `setup_required: true`.
   `POST /api/v1/setup` requires the operator's `AEGRAIL_HUB_SETUP_TOKEN`. Missing or short
   configuration returns `403 setup_disabled`. Incorrect proof returns `403 invalid_setup_token`.
2. `POST /api/v1/session` with `{login, password}` (login is the email). When the account has an
   authenticator, Hub answers `401 authenticator_required` until the request also carries `code`.
3. Hub sets the HttpOnly, SameSite=Strict `aegrail_session` cookie; `GET /api/v1/session` returns
   the `csrf_token`.
4. A session is dashboard-ready when the account has its authenticator on, does not require 2FA,
   or signed in with its linked Google account. A password session of an owner without
   authenticator can only use the `/api/v1/session/*` routes to turn it on. Turning it on ends
   every session of the account; the person signs in again with password and code.
5. With `AEGRAIL_HUB_OIDC_CONFIG_FILE` set, `POST /api/v1/federation/start` sends the browser to
   Google. `GET /auth/oauth/google/callback` first redirects to `/api/v1/federation/callback`
   with the original query; that completion route returns it to `<public URL>/dashboard/`. A Google
   identity signs in only the account it was linked to (`{link: true}` while signed in), by its
   exact issuer and subject; an email address links nothing.

Every dashboard request sends:

```text
X-Aegrail-Dashboard-Protocol: aegrail.dashboard.v1
```

Every mutating dashboard request also sends:

```text
X-Aegrail-CSRF: <csrf_token from GET /api/v1/session>
```

Hub rejects mutating requests with a missing/invalid protocol header or CSRF token. The CSRF token is bound to the HttpOnly session cookie. Sign-in requests without a session (`POST /api/v1/session`, `POST /api/v1/setup`, a Google sign-in start) still need the protocol header. `/healthz`, Agent ingest and the federation callback (a top-level redirect from Google, protected by its state and attempt cookie) are not part of the dashboard protocol.

Sign-in routes answer errors as `{"error": {"code": "...", "message": "..."}}`; the codes are
`invalid_login`, `authenticator_required`, `invalid_code`, `too_many_attempts`, `unauthorized`,
`csrf_failed`, `setup_done`, `invalid_input`, `authenticator_on`, `no_authenticator`,
`authenticator_unavailable`, `setup_expired`, `only_sign_in`, `federation_disabled`,
`federation_unavailable`. The rest of the dashboard API keeps `{"error": "<message>"}`.

Sign-in is rate-limited per peer address (in Redis when configured, and always in process):
ten attempts a minute per login, thirty per address, ten per minute for setup, Google starts and
each account's authenticator changes. At most two password checks run at once (each holds
64 MiB). Ten failed attempts lock an account for 15 minutes. A TOTP code is accepted only for a
later time step than the last accepted one, so a code cannot be used twice.

Access levels used by the router:

- `viewer`: read-only dashboard access
- `operator`: triage and allowlist actions
- `admin`: user and access management

## Public And Session Routes

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/healthz` | public | Dependency-aware health check; returns `503` when required services are unhealthy. |
| `GET` | `/api/v1/session` | public | `{authenticated, login_configured, sso, setup_required, dashboard_ready, csrf_token?, user?}`. |
| `POST` | `/api/v1/session` | public | Sign in with `{login, password, code?}`. |
| `DELETE` | `/api/v1/session` | session | Sign out. |
| `POST` | `/api/v1/setup` | setup token | `{setup_token, email, display_name, password}` creates the first owner and signs it in. Later attempts return `409 setup_done`. |
| `GET` | `/api/v1/federation` | public | `{enabled, passive, social_providers}`; `404 federation_disabled` without Google sign-in. |
| `POST` | `/api/v1/federation/start` | public; `{link: true}` needs a session | `{authorization_url}` to send the browser to. |
| `GET` | `/auth/oauth/google/callback` | Google's registered redirect | `303` to the same-origin `/api/v1/federation/callback` with the unchanged query, `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. |
| `GET` | `/api/v1/federation/callback` | federation completion | Validates state and the host-only attempt cookie, then `303` to `<public URL>/dashboard/`, plain or with `?signin=failed`, `?link=done`, `failed` or `conflict`. |
| `GET` | `/api/v1/session/authenticator` | any session | `{enabled, available}`. |
| `POST` | `/api/v1/session/authenticator/setup` | any session | New authenticator key, shown once: `{secret, uri, setup_token}` (10 minutes). |
| `POST` | `/api/v1/session/authenticator` | any session | Turn it on with `{password, setup_token, code}`; ends every session of the account. |
| `DELETE` | `/api/v1/session/authenticator` | any session | Turn it off with `{password, code}`. |
| `GET` | `/api/v1/session/federation` | any session | `{enabled, linked, issuer?, linked_at?, by?}`. |
| `DELETE` | `/api/v1/session/federation` | any session | Unlink Google: `{unlinked}`; `409 only_sign_in` for an account without a password. |

## Notifications

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/notifications/push/config` | viewer | Return whether browser push is configured and the public VAPID key. |
| `POST` | `/api/v1/notifications/push/subscriptions` | viewer | Save or refresh the current user's browser push subscription. |
| `DELETE` | `/api/v1/notifications/push/subscriptions` | viewer | Disable the current user's browser push subscription by endpoint. |
| `POST` | `/api/v1/notifications/push/subscriptions/delete` | viewer | Same disable action for browsers/clients that avoid DELETE request bodies. |

Push subscription requests send the browser `endpoint` and `keys.p256dh` /
`keys.auth` values returned by `PushSubscription.toJSON()`. The private VAPID
key never leaves the Hub environment. Each user may have ten devices. Refreshing an endpoint
or replacing a disabled device works at the limit. The Hub accepts HTTPS endpoints from
Google FCM, Mozilla, Apple and Windows Push Notification Services, a P-256 public key and
a 16-byte authentication secret. It rejects redirects and subscription bodies over 8 KiB.

## Access limits

Only owners can grant ownership, edit or delete an owner account, or reset an owner's
authenticator. Admins retain these controls for other accounts.

A project restriction on an API token requires its organization. An app restriction requires
both parents. An organization-wide `gate:feed` token cannot carry a project or app restriction.
Reissue existing tokens with incomplete scopes before upgrading.

## Findings And Signals

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/findings` | viewer | List findings by scope. |
| `GET` | `/api/v1/findings/{id}` | viewer | Get one finding with evidence. |
| `PATCH` | `/api/v1/findings/{id}/status` | operator | Set `open`, `acknowledged`, `resolved`, or `false_positive`. |
| `POST` | `/api/v1/findings/baseline` | operator | Accept current open findings as initial baseline. |
| `POST` | `/api/v1/findings/{id}/file-ignore` | operator | Create a scoped file ignore rule from a finding. |
| `POST` | `/api/v1/findings/{id}/browser-script-allowlist` | operator | Allow a browser script value from a finding. |
| `GET` | `/api/v1/timeline` | viewer | List normalized timeline events/signals. |
| `GET` | `/api/v1/coverage` | viewer | List Agent config coverage snapshots. |
| `GET` | `/api/v1/rules` | viewer | List registered detection rules. |

Common filters:

```text
org
project
environment
app
since
limit
```

`GET /api/v1/timeline` also accepts exact signal lookups with repeated
`id=<event_id>` values or a comma-separated `ids=<event_id>,<event_id>` value.
When IDs are supplied, Hub ignores the `since` window and returns matching
events inside the requested org/project/environment/app scope. The dashboard
uses this for issue detail timelines so old linked evidence still opens.

## Traffic, Browser Scripts, And Deployments

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/traffic` | viewer | Return scoped request totals, status counts, adaptive timeline buckets, top IPs, paths, and parsed User-Agents. Defaults to the last 24 hours. |
| `GET` | `/api/v1/traffic/ips/{ip}` | viewer | Return scoped IP activity, cached network/DNS/provider intelligence, and manual policy. |
| `PATCH` | `/api/v1/traffic/ips/{ip}/policy` | operator | Set the `neutral`, `trusted`, or `blocked` review label using the authenticated operator identity. `blocked` is context for operators; Aegrail does not configure a proxy or firewall. |
| `GET` | `/api/v1/traffic/user-agents/{hash}` | viewer | Return parsed User-Agent identity, activity, paths, IPs, and recent request samples. |
| `GET` | `/api/v1/traffic/bots` | viewer | List the highest-volume scoped bot, crawler, and automation User-Agents, plus complete aggregate request/error/verification totals and explicit truncation metadata. |
| `GET` | `/api/v1/browser/scripts` | viewer | List observed browser scripts. |
| `GET` | `/api/v1/browser/script-allowlist` | viewer | List script allowlist entries. |
| `POST` | `/api/v1/browser/script-allowlist` | operator | Add a domain, inline hash, or tag-manager ID allowlist entry. |
| `PATCH` | `/api/v1/browser/script-allowlist/{id}/status` | operator | Enable/disable an allowlist entry. |
| `GET` | `/api/v1/deployments` | viewer | List deployment markers. |
| `POST` | `/api/v1/deployments` | operator | Create an app-scoped, context-only deployment marker. It never changes finding status, visibility, severity, or risk. The compatibility `acknowledged_findings` response value is always zero. |

Traffic GET routes accept `org`, `project`, `environment`, optional `app`,
`since`, `until`, and `limit`. The default window is 24 hours and the maximum
raw request window is 30 days. The dashboard offers rolling presets for 15 and
30 minutes; 1, 3, 6, 12, and 24 hours; and 3, 7, 10, 14, and 30 days. Timeline
buckets adapt to the requested window. Top-list responses are bounded; their row-level
counts describe the represented rows rather than an unbounded estate-wide
ranking. IP trust is never inferred from reverse DNS or a
recognized provider: only the manual `trusted` policy sets `trusted: true`.
Thirty-day traffic availability requires `AEGRAIL_RETENTION_EVENTS` to remain at
least `30d`; the default is `180d`.

## Model Analysis And Reports

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `POST` | `/api/v1/findings/{id}/model-analysis` | operator | Generate a model report for one finding. |
| `GET` | `/api/v1/findings/{id}/model-analysis` | viewer | List model reports for one finding. |
| `GET` | `/api/v1/model-analysis` | viewer | List model reports. |
| `GET` | `/api/v1/reports/finding-review` | viewer | Return findings with deterministic Hub guidance and latest model report side by side. |
| `GET` | `/api/v1/reports/model-analysis` | viewer | List model reports. |
| `GET` | `/api/v1/reports/model-analysis/{id}` | viewer | Get one model report. |

## Users And Inventory

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/access/users` | admin | List Hub users. |
| `POST` | `/api/v1/access/users` | admin | Create a Hub user with a password. Duplicate normalized emails return `409` and do not update existing users. The first user comes from `POST /api/v1/setup`. |
| `PATCH` | `/api/v1/access/users/{id}` | admin | Update user display/access/status settings. |
| `DELETE` | `/api/v1/access/users/{id}` | admin | Delete a Hub user. A user cannot delete their own account or the last active owner. |
| `DELETE` | `/api/v1/access/users/{id}/totp` | admin | Turn a lost authenticator off and end every session of the account. Each person turns their own authenticator on. |
| `GET` | `/api/v1/inventory/scopes` | viewer | List the full organization/project/environment/app/service/host/agent tree. |
| `GET` | `/api/v1/inventory/apps` | viewer | List apps for a scope. |
| `GET` | `/api/v1/inventory/services` | viewer | List services for a scope/app. |
| `GET` | `/api/v1/inventory/hosts` | viewer | List hosts for a scope. |
| `GET` | `/api/v1/inventory/agents` | viewer | List agents for a host. |
| `GET` | `/api/v1/inventory/topology` | viewer | Load dashboard topology. |
| `POST` | `/api/v1/inventory/companies` | admin | Create/update a company. |
| `PATCH` | `/api/v1/inventory/companies/{id}` | admin | Edit a company display name and slug. |
| `POST` | `/api/v1/inventory/sites` | admin | Create/update a site project, environment, app, and service. |
| `PATCH` | `/api/v1/inventory/projects/{id}` | admin | Edit a site/project display name and slug. |
| `PATCH` | `/api/v1/inventory/environments/{id}` | admin | Edit an environment display name and slug. |
| `PATCH` | `/api/v1/inventory/apps/{id}` | admin | Edit an app display name, slug, and platform kind. |
| `PATCH` | `/api/v1/inventory/services/{id}` | admin | Edit a service display name, slug, and role. |
| `POST` | `/api/v1/inventory/nodes` | admin | Create a node and return the generated wire config sample. Returns `409` if the agent id is already provisioned with a wire public key. |
| `PATCH` | `/api/v1/inventory/hosts/{id}` | admin | Edit a node/host slug, hostname, region, and visible labels. |
| `PATCH` | `/api/v1/inventory/agents/{id}` | admin | Edit an attached agent node id and version label. |
