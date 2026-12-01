# highscores.hackertours.by.vincent.mahn.ke

Hosts the container serving [highscores.hackertours.by.vincent.mahn.ke](https://highscores.hackertours.by.vincent.mahn.ke).

Shared Hackertours racing leaderboard for the Nintendo 3DS, Xbox 360 and Nintendo
Switch homebrew ports. Node.js 26, built-in SQLite, and Keycloak client-credentials authentication.
Reads are public; each console platform has its own confidential service account.
The complete machine-readable API is available at `/openapi.json`.

## API

| Method | Path | Authentication | Result |
| --- | --- | --- | --- |
| GET | `/healthz` | None | `{"status":"ok"}` after a database read |
| GET | `/api/scores/:course[?limit=N][&scope=S]` | None | All scores, or the first N |
| GET | `/api/courses[?scope=S]` | None | `[{"course":"ccchh","count":1,"bestMs":12345}]`, sorted by course |
| POST | `/api/scores` | Bearer access token | 201 for a new score, 200 for an existing id |
| GET | `/api/tracks/:event[?scope=S]` | None | Gleis of every known tour slot of a pretix event |
| PUT | `/api/tracks/:event[?scope=S]` | Bearer access token | Report tour slots; returns the event's Gleis map |

### Scopes

Scores and Gleis maps are kept apart per pretix shop and event, so switching an app between two shops (e.g. the live
shop and a local test instance) or two events never mixes their data. The **scope** is
`<host>[:<port>][<path prefix>]/<organizer>/<event>` in lowercase, built by the app from its pretix `base_url` without
scheme, user info, query, fragment or default port, e.g. `tickets.hamburg.ccc.de/hackertours/40c3ht`. It must match
`^[a-z0-9.-]+(:[0-9]{1,5})?(/[a-z0-9._~-]+)*/[a-z0-9._-]+/[a-z0-9._-]+$` and be at most 200 bytes.

Reads and tracks reports take it as `?scope=` (at most once); score submissions as the optional body field `scope`.
Requests **without** a scope use the legacy scope: the data released console apps have always seen, unchanged. Each
scope has its own rankings, course list and Gleis map. Score ids stay unique across scopes: re-posting an id returns
the stored row, whatever scope the retry names. Databases of earlier versions are migrated in place on start;
their rows belong to the legacy scope.

Scores are ordered by `ms ASC`, then `achievedAt ASC`, then canonical id for
otherwise exact ties. Unknown courses return `[]`. `limit` must occur at most once
and be a positive safe integer (maximum 9007199254740991); omit it for all scores.
GET returns rows like:

```json
[{"name":"VIM","ms":12345,"platform":"3ds","achievedAt":1792956000,"submittedAt":1792956042}]
```

`achievedAt` is the console's clock; `submittedAt` is the server's receive time of the first submission (Unix
seconds), `null` for scores stored before it was recorded. A retry never changes it. Clients ignore fields they don't
know, so further fields may be added.

POST accepts `Content-Type: application/json`, at most 4096 bytes, with **only**
these five fields and the optional `scope`:

```json
{"id":"12345678-1234-4234-8234-123456789abc","course":"ccchh","name":"VIM","ms":12345,"achievedAt":1792956000}
```

| Field | Validation |
| --- | --- |
| id | Client-generated UUID-shaped string or 32 hex digits; case-insensitive; stored lowercase without hyphens |
| course | Shared racemap venue id matching `^[a-z0-9_-]{1,31}$` |
| name | Initials matching `^[A-Z0-9._-]{1,3}$` |
| ms | Integer 1–5999999 inclusive |
| achievedAt | Integer Unix **seconds**, at least 1577836800 (2020-01-01), no later than server time +14 h +300 seconds (the 3DS clock runs on local time without a time zone; `submittedAt` is the server's own time) |
| scope | Optional; see [Scopes](#scopes). Omitted for the legacy scope |

Keep the same id across retries. After validating the request, a duplicate id
returns the original row unchanged, even when the new valid fields differ.
Both 200 and 201 return `{id,scope,course,name,ms,platform,achievedAt,submittedAt}` (`scope` is `""` for the legacy scope). The platform is
assigned exclusively from the token's `azp` claim (`3ds`, `xbox`, `switch` or `gba`); never send it
in the body. Sync the console clock before submitting; do not send milliseconds
for `achievedAt`.

Errors are JSON `{"error":"description"}`: 400 for invalid input, 401 for absent,
invalid, wrongly signed or expired tokens, 403 for a signed token from another
client, 404 for unknown routes, and 429 for the per-client quota (60 POST attempts
per fixed server minute, including invalid bodies and retries). Respect the
`Retry-After` seconds on 429. A network failure or 5xx can be retried using the
same id. Refresh the access token on expiration/401, not on every score.

### Departure board Gleise

The 3DS and Switch departure boards stand at Gleis 1 or 2 and show only the tours on their own Gleis.
Consoles PUT the tour slots they read from pretix (`event` is the pretix event slug, same pattern as `course`):

```json
{"tours":[{"id":123,"startsAt":1798462200}]}
```

`id` is the pretix item id (unique, non-negative integer); `startsAt` is the departure as the consoles' local
wall-clock seconds (no time zone), 1577836800–4102444800. At most 300 tours and 16384 bytes. GET and PUT both
return `{"event":"40c3ht","tracks":[{"id":123,"startsAt":1798462200,"gleis":1}]}` sorted by `startsAt`, then id.

With [hub badges](#hub-badges) on, a track also carries the tour's CCC hub badge: `badgeId` (the badge's UUID) and,
when the hub has an image for it, `badgeImage` (an https URL of at most 256 bytes; PNG or JPEG, square, 256–512 px),
which the boards show with the QR while the tour departs:
`{"id":7001,"startsAt":1798462200,"gleis":1,"badgeId":"0f7d0b92-…","badgeImage":"https://usercontent.events.ccc.de/…"}`.
Both are left out when the tour has no badge or the shop or hub can't be reached. `badge`, the text of the QR code (a
redeem link `https://events.ccc.de/congress/2026/hub/me/redeem_badge/<token>/`), stays defined but is filled by the
consoles, not the service. Clients must ignore fields they don't know (the 3DS and Switch parsers do).

An unseen id gets a Gleis that **never changes** afterwards, so a departure that is on a board stays there
(unless an admin deletes the assignment on the [admin page](#admin-page); the id is then unseen again).
Unseen ids are placed in start order (then id). Each goes to **Gleis 1** unless a tour there departs less than 15
minutes before or after it (a board shows a tour until 15 minutes after its start, so it couldn't show both in time);
then to Gleis 2. When both are taken in that window (three departures within 15 minutes), it goes to the Gleis with
fewer such neighbours, ties to Gleis 1, and the server logs a warning. So Gleis 2 is only used when departures are
close together, e.g. for the second of two tours that start together. A known id with a
changed `startsAt` keeps its Gleis. Ids missing from a report are kept. Every scope has its own map, assigned by
the same rule, so equal tour lists on two shops get equal Gleise. PUT shares the per-client quota with
score submissions.

## Admin page

`/admin` lets admins correct the boards and see every Gleis map. It logs in with Keycloak (OIDC authorization code flow with PKCE, state and
nonce, confidential client `OAUTH_CLIENT_ID`); the id token and access token are verified against the realm's JWKS.
Admins are users whose access token lists the role `ADMIN_ROLE` under `resource_access[ADMIN_ROLE_CLIENT]`, by
default `realm-management` / `manage-users`, as in reports.by.vincent.mahn.ke. Anonymous visitors only get a login
button, other logged-in users "Not authorised"; neither sees any data.

The page is server-rendered HTML styled with [halfmoon](https://www.gethalfmoon.com) 2.0.2 from jsDelivr (pinned with Subresource
Integrity); a nonce'd script follows the system's light or dark mode. Its `Content-Security-Policy` is `default-src 'none'` and allows
exactly that stylesheet, `data:` images (halfmoon's select arrows), with hub badges on also images from the hub's
media host (`HUB_MEDIA_ORIGIN`), and the nonce'd inline style and script. `Referrer-Policy` is `same-origin`.

| Path | Purpose |
| --- | --- |
| GET `/admin` | Login button, "not authorised", or the boards (`?view=gleise`: the Gleis overview) |
| GET `/admin/login` | Starts the login at Keycloak |
| GET `/admin/callback` | Keycloak's redirect target (`APP_BASE_URL/admin/callback`) |
| POST `/admin/logout` | Ends the session (local only; the Keycloak session stays) |
| POST `/admin/scores` | Edit (`action=update`, `name`, `time`) or delete (`action=delete`) a score by `id` |
| POST `/admin/tracks` | Delete one tour's Gleis (`action=delete`, `scope`, `event`, `id`) or a whole map (`action=delete-map`) |
| POST `/admin/badges` | Set a tour's hub badge (`scope`, `event`, `tour` key, `badge`: a badge UUID, `none` or `auto` for the name match) |

Admins pick the server (the host part of the scope, or "legacy (no scope)") and one of its events
(`organizer/event`); the page then shows one table per course of that scope with rank, name, time, platform, achieved
(console clock) and submitted (server time), both in Europe/Berlin. Name and time can be edited and entries deleted.
An edit keeps `achievedAt` and `submittedAt`. A deleted score comes back only if a console re-submits its id.

The **Gleise** tab lists every tour of the selected scope's Gleis maps (one per tracks `:event`), grouped by day and
ordered by start: start time, tour id, title, Gleis badge, the platform that first reported it and when it was assigned.
Above each day's table a departure board shows one column per Gleis. Start times are the consoles' wall-clock seconds
and are shown as given (formatted as UTC, i.e. the shop's local time); assigned times are Europe/Berlin. Admins can
delete one tour's Gleis or a whole map; a deleted tour gets a new Gleis, by the usual rule, at the next PUT, which may
differ from the one the boards showed.

Tour titles come from the shop's public pretix widget for that scope
(`https://<scope>/widget/product_list?style=list&lang=de`): an event series' `events[]` (`subevent` → `name`, without
the "Tag N, HH:MM" part; up to 10 pages) or a single event's `items_by_category[].items[]` (`id` → `name`). Results are
cached for 10 minutes (failures for 1 minute). The lookup only runs for scopes in the database, only over https on the
default port, and only for host names: IP literals, `localhost`, names without a dot and local suffixes are refused,
and every resolved address must be public (no loopback, private, link-local, CGNAT, ULA, multicast or reserved ranges,
also as IPv4-mapped IPv6); the connection uses exactly the checked addresses, follows no redirects and is limited to
5 seconds and 1 MiB. Legacy scopes, local shops (e.g. `127.0.0.1:8345/…`) and failed lookups show ids only, with the
reason in a note.

### Hub badges

With `HUB_API_TOKEN` and `HUB_ASSEMBLY` set, every tour on the boards gets a [CCC hub](https://api.events.ccc.de/congress/2026/docs)
badge. There is one badge per tour, not per date. The service reads the assembly's badges from the hub API v2
(`GET /assemblies/?slug=` once when `HUB_ASSEMBLY` is a slug, then `GET /badges/?assemblyID=…&pageSize=100&page=…`, at most
10 pages) with `Authorization: Bearer HUB_API_TOKEN`, follows no redirects, and caches the list for 5 minutes (a failure for
1 minute, keeping the last good list). Only badges with a UUID and a name are kept, and only https image URLs (a relative
one is resolved against `HUB_API_URL`). Logs name only the HTTP status, never the token.

A tour's key is its shop title as the consoles show it, lowercased: without the language "(Deutsch)", the series
date's ": Tag 1, 16:30" and a single event's "Day 1: 14:15 –" prefix. By default a tour gets the badge whose name
contains that key (of several, the shortest name). The **Badges** section at the end of the Gleise tab lists each
Gleis map's tours (event, tour name) with a dropdown of all badges: "Name match: …" (the default), "None" or any
badge. A change saves at once (a nonce'd script submits the form; without JavaScript a Save button does) and is
stored per scope, Gleis map and tour key, so it applies to every date of the tour. The badge's image is shown when it is
on `HUB_MEDIA_ORIGIN`; hub names and URLs are escaped. Without the hub variables the section says that badges are off,
and the Gleis maps carry no badge fields.

The login state and the session are encrypted cookies (A256GCM, key derived from `SESSION_SECRET`), `HttpOnly`,
`SameSite=Lax`, and `Secure` with the `__Host-` prefix when `APP_BASE_URL` is https. Sessions last 4 hours; the admin
role is checked at login, so a removed role takes effect at the next login at the latest. Every POST needs the session's
CSRF token and is refused from another origin.

## Console authentication

Terraform in `mahn-ke/repos` creates these separate service accounts:

| Platform | Client id | Private console setting |
| --- | --- | --- |
| Nintendo 3DS | `highscores-hackertours-3ds` | Matching client id and secret in private `config.ini` |
| Xbox 360 | `highscores-hackertours-xbox` | Matching client id and secret in private `config.ini` |
| Nintendo Switch | `highscores-hackertours-switch` | Matching client id and secret in private `config.ini` |
| Game Boy Advance | `highscores-hackertours-gba` | Secret in `HT_CLIENT_SECRET` of the GBA's link server (it submits for the GBA) |

Obtain a token over HTTPS (do not disable certificate verification):

```sh
curl --fail-with-body \
  https://sso.by.vincent.mahn.ke/realms/sso.by.vincent.mahn.ke/protocol/openid-connect/token \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode "client_id=$CONSOLE_CLIENT_ID" \
  --data-urlencode "client_secret=$CONSOLE_CLIENT_SECRET"
```

The JSON response contains `access_token`, `token_type: Bearer`, and `expires_in`
(3600 seconds). Cache it in memory until shortly before expiry. Then submit:

```sh
curl --fail-with-body https://highscores.hackertours.by.vincent.mahn.ke/api/scores \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  --data '{"id":"12345678-1234-4234-8234-123456789abc","course":"ccchh","name":"VIM","ms":12345,"achievedAt":1792956000}'
```

Use the actual completion timestamp, not this example's fixed timestamp.
JWT verification uses the realm's remote JWKS, RS256, exact issuer, expiration,
and required `iat`, `sub`, `azp` claims. No console client secret is needed by the
backend. Browser login, password grants, and refresh-token grants are not enabled.

**Trust boundary:** shared console credentials and client-reported race times
are extractable/forgeable. This provides platform attribution, not player identity
or anti-cheat guarantees. Do not commit secrets, log tokens, or expose Terraform
credential output publicly. A compromised platform secret must be rotated in
Keycloak and replaced on that platform's consoles.

## Configuration and persistence

| Environment | Default / purpose |
| --- | --- |
| PORT | 3000 inside the container |
| DATABASE_PATH | `/data/scores.sqlite` |
| OAUTH_URL | `https://sso.by.vincent.mahn.ke/realms/sso.by.vincent.mahn.ke` (exact issuer) |
| OAUTH_CONSOLE_3DS_CLIENT_ID | Required, allowed 3DS `azp` |
| OAUTH_CONSOLE_XBOX_CLIENT_ID | Required, distinct allowed Xbox `azp` |
| OAUTH_CONSOLE_SWITCH_CLIENT_ID | Optional, distinct allowed Switch `azp`; without it Switch tokens get 403 |
| OAUTH_CONSOLE_GBA_CLIENT_ID | Optional, distinct allowed GBA `azp`; without it GBA tokens get 403 |
| OAUTH_CLIENT_ID | Admin page: confidential Keycloak client (repository secret from `mahn-ke/repos`) |
| OAUTH_CLIENT_SECRET | Admin page: its secret (repository secret from `mahn-ke/repos`) |
| SESSION_SECRET | Admin page: at least 32 random characters, set by hand (e.g. `openssl rand -base64 48`) |
| APP_BASE_URL | Admin page: public base URL; compose defaults to `https://highscores.hackertours.by.vincent.mahn.ke` |
| ADMIN_ROLE_CLIENT | `realm-management`: client whose role makes a user an admin |
| ADMIN_ROLE | `manage-users`: that role |
| HUB_API_TOKEN | Hub badges: a personal hub API token with the `read` scope (repository secret, set by hand; valid 180 days) |
| HUB_ASSEMBLY | Hub badges: the Hackertours assembly's UUID or slug |
| HUB_API_URL | `https://api.events.ccc.de/congress/2026`: the hub API v2 base |
| HUB_MEDIA_ORIGIN | `https://usercontent.events.ccc.de`: the hub's image host, allowed in the admin page's CSP |

Without `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `APP_BASE_URL` and a `SESSION_SECRET` of 32+ characters `/admin`
answers 503; the API is unaffected. Without `HUB_API_TOKEN` and `HUB_ASSEMBLY` the hub badges are off.

Compose publishes host port **3021** (3020 is already used by Multiworld), and stores SQLite in named volume `scores`.
The process runs as the unprivileged `node` user. SQLite WAL mode preserves
committed scores across restarts. The generated backup/restore workflows cover
named Compose volumes. For a guaranteed consistent manual snapshot, stop the app
before copying the volume (including any WAL/SHM files), or use SQLite's online
backup API; copying only the live `.sqlite` file can omit committed WAL data.

## Development and deployment

```sh
cd app
npm ci
npm test
OAUTH_CONSOLE_3DS_CLIENT_ID=highscores-hackertours-3ds \
OAUTH_CONSOLE_XBOX_CLIENT_ID=highscores-hackertours-xbox \
OAUTH_CONSOLE_SWITCH_CLIENT_ID=highscores-hackertours-switch \
DATABASE_PATH=./scores.sqlite npm start
# The deploy workflow uses this exact test target:
docker build --target test .
```

Tests use locally generated RSA keys and an injected local JWKS; the admin login runs against a fake OIDC provider
on loopback, the title lookup against a fake pretix widget on loopback (a test-only origin override) and an
injected DNS resolver, and the hub badges against a fake hub API on loopback. No Keycloak or network service is contacted. Persistence fixtures are project-relative and
removed after testing.

The repository, DNS/proxy setup, deployment and volume backup workflows,
`infrastructure/`, and `service/` scaffolding are generated by `mahn-ke/repos`.
They are intentionally not duplicated here. Applying its infrastructure PR also
sets repository Actions secrets `OAUTH_URL`, `OAUTH_CONSOLE_3DS_CLIENT_ID/SECRET`,
`OAUTH_CONSOLE_XBOX_CLIENT_ID/SECRET` and `OAUTH_CONSOLE_SWITCH_CLIENT_ID/SECRET`. Compose passes **only the console
IDs and issuer** into this service. The admin page's `oauth_clients` entry adds `OAUTH_CLIENT_ID`,
`OAUTH_CLIENT_SECRET` (and `OAUTH_NAME`, `OAUTH_URL`); `SESSION_SECRET`, `HUB_API_TOKEN` and `HUB_ASSEMBLY` must be added as
repository secrets by hand (`~/ghorg/mahn-ke/set-github-secrets.sh mahn-ke/highscores-hackertours-by-vincent HUB_API_TOKEN -`). Actions secrets cannot be read back; after apply,
retrieve the matching secrets securely from the sensitive Terraform output:

```sh
terraform -chdir=infrastructure output -json highscores_console_credentials
```

Run that command in `mahn-ke/repos` with authorized state access. Copy each
platform's `client_id`, `client_secret`, and `token_url` to its private console
configuration. The credentials are also stored in sensitive Terraform state.

### First push after Terraform creates the repository

Terraform creates remote bootstrap commits, so do not force-push this independent
local history over them. Fetch and merge the generated history, retaining this
implementation if generated starter application files conflict, then push:

```sh
git fetch origin main
git merge --allow-unrelated-histories origin/main
# Resolve any starter-file conflicts, retaining local app/ and docker-compose.yml.
# Keep the generated workflows, infrastructure/ and service/ files.
git push -u origin main
```

If branch protection rejects direct push, push the merged result to a new branch
and open a PR instead. No Terraform apply, service push, or live deployment is
performed while preparing this repository.
