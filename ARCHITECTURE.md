# threats-platform — Architecture & Operations

_Last reviewed: 2026-10-29 against `main`, the live `threats.top` deployment, and the Pro subscription API. Amended 2026-12-08 for the two-layer freshness verdict (sections 5 and 7), the content-checked snapshot overlay (6.1), and snapshot identity with the published gate verdict (6.4)._

This document describes what is deployed and why. When a script, page, feed, workflow, or API route changes materially, this file changes in the same pull request.

---

## 1. What this is

A static threat-intelligence publication plus one small transactional API. Free, official, no-key sources are collected by scheduled GitHub Actions, normalised into committed JSON, validated before publication, and served by GitHub Pages at `threats.top`.

The public site has no database server, no long-running backend, and no runtime dependency. The Cloudflare Worker `threats-platform-api` on `api.threats.top` handles Pro operations and accepts authenticated, privacy-reduced telemetry from an optional, separately isolated Cowrie honeypot. D1 stores operational records and minute/country sensor aggregates; the Worker never writes to git or serves or alters the static feeds. A second Worker, `threats-scheduler`, only dispatches collection.

Three properties are non-negotiable:

1. **No demo data.** Every published number comes from a live upstream. An empty or malformed feed is a failure, not a reason to render a placeholder.
2. **No direct path to `main`.** Automated and manual changes both arrive as pull requests that must pass the required checks.
3. **Subscription data never enters git.** Orders, emails, phone numbers, and licence hashes live in D1; the repository contains code and public feeds only.

---

## 2. High-level architecture

```mermaid
flowchart TB
    subgraph Sources["Free upstreams (no API key)"]
        NVD[NVD 2.0]
        KEV[CISA KEV]
        GHSA[GitHub Security Advisories]
        EDB[Exploit-DB RSS]
        CERT[CERT-EU RSS]
        WIZ[Wiz Cloud Threat Landscape]
        PD[ProjectDiscovery programs]
        RL[ransomware.live]
        OP[OpenPhish]
        VEND[MSRC + Ubuntu RSS]
        EPSS[FIRST EPSS]
    end

    subgraph Collect["scripts/run_collectors.py (hourly trigger, cadence-driven)"]
        CVE[cve_feed.py]
        GHSAF[ghsa_feed.py]
        EDBF[exploitdb_feed.py]
        CERTF[cert_eu_feed.py]
        WIZF[wiz_feed.py]
        DOM[collector.py]
        RWF[ransomware_feed.py]
        PHF[phishing_feed.py]
        ADV[advisories_feed.py]
        EPSSF[epss_feed.py]
        IOC[iocs_feed.py]
        STATUS[status.py]
    end

    subgraph Validate["Gate"]
        VALIDATE[scripts/validate_feeds.py]
        TESTS[validate.yml: Feed data / Unit tests / Python tests]
    end

    subgraph Publish["Delivery"]
        PR[automation/data-* pull request]
        RULE[ruleset protect-main<br/>no bypass, squash only]
        PAGES[GitHub Pages<br/>threats.top]
    end

    subgraph Pro["Pro (separate, transactional)"]
        API[threats-platform-api<br/>api.threats.top]
        D1[(D1 threats-platform)]
        API --> D1
    end

    subgraph Sensor["Optional, isolated live sensor"]
        COWRIE[Cowrie SSH honeypot]
        FORWARDER[Forwarder<br/>IP to country, aggregate by minute]
        COWRIE --> FORWARDER
        FORWARDER -->|authenticated country counts| API
    end

    DATA[(data/*.json<br/>committed)]

    NVD & KEV --> CVE
    GHSA --> GHSAF
    EDB --> EDBF
    CERT --> CERTF
    WIZ --> WIZF
    PD --> DOM
    RL --> RWF
    OP --> PHF
    VEND --> ADV
    EPSS --> EPSSF
    PHF & RWF --> IOC
    CVE & GHSAF & EDBF & CERTF & WIZF & DOM & RWF & PHF & ADV & EPSSF & IOC --> STATUS

    CVE & GHSAF & EDBF & CERTF & WIZF & DOM & RWF & PHF & ADV & EPSSF & IOC --> DATA
    DATA --> VALIDATE
    VALIDATE --> PR
    PR --> TESTS
    TESTS --> RULE
    RULE --> DATA
    DATA --> PAGES
    PAGES -. checkout, Pro console, admin .-> API
    PAGES -. public minute/country sensor feed .-> API
    PAGES -. STIX reads cves.json and iocs.json .-> API
```

The loop at the top is the public pipeline: a collector never writes to production. It writes a candidate file, the validator inspects it against the previous committed version, and only a pull request that passes all three checks can update `main`, from which Pages deploys.

The Pro path is deliberately separate. The Worker owns orders, subscriptions, licences, and admin sessions in D1; it reads the published feeds over HTTPS when a licensed buyer asks for STIX. It has no write path to git and no path into the collection pipeline.

---

## 3. Repository layout

```
.github/
  workflows/
    update-data.yml       hourly collection → validate → automation PR
    validate.yml          pull-request gate: Feed data, Unit tests, Python tests
  dependabot.yml          SHA-pinned action updates
assets/
  app.css                 shared design system
  app.js                  esc(), time helpers, tabs, fetch helpers
  app.test.mjs            XSS and time-helper tests
  live-map.js             pure map helpers for claims, snapshots and sensor counts
  live-map.test.mjs       window, replay, aggregation and ingest-state tests
  checkout.js             subscribe page helpers and wiring
  admin.js                owner console helpers and wiring
  pro.js                  licence activation and STIX download
data/                     committed JSON; this is the database
  cves.json               NVD window + KEV
  cves_headline.json      bounded homepage slice
  ghsa.json               GitHub advisories
  exploitdb.json          Exploit-DB
  cert_eu.json            CERT-EU
  wiz.json                Cloud incidents and campaigns
  domains.json            bug bounty programs
  manual.json             hand-edited scope, merged into domains.json
  ransomware.json         leak-site claims
  phishing.json           defanged OpenPhish URLs
  advisories.json         Microsoft and Ubuntu notices
  epss.json               EPSS scores for the CVE window
  iocs.json               derived phishing + ransomware indicators
  live.json               geo-placed claims and phishing-host snapshot
  status.json             per-source freshness and health
  validation.json         the gate's own verdict, with each feed's content ID
  schema/                 JSON Schema per feed, generated from CONTRACT (not a feed dir)
scripts/
  run_collectors.py       cadence selection, subprocess isolation, status
  status.py               source table, freshness rules, status document
  feed_io.py              atomic writes, provenance envelope, escaping helpers
  normalize.py            timestamp normalisation and self-check
  validate_feeds.py       the gate and the contract source of truth
  build_schemas.py        emits data/schema/ from the gate's own CONTRACT table
  dev.py                  local test/validate/sync/serve CLI
  cowrie_forwarder.py     privacy-reduced project sensor ingestion
  setup-ruleset.sh        idempotent repository protection
  admin-credentials.mjs   owner-run password hash + TOTP enrolment URI generator
  *_feed.py               one collector per source
  tests/                  Python unit tests and fixtures
admin/
  index.html              owner console: login, orders, subscriptions, audit, settings
worker/
  wrangler.toml           Worker name, api.threats.top, D1 binding, daily cron
  migrations/0001_init.sql  settings, customers, orders, subscriptions, licenses, audit
  migrations/0002_sensor_events.sql minute/country SSH observation counts
  src/edge.mjs            privacy-reduced observation of unmatched requests
  src/index.mjs           router, CORS, error mapping, scheduled prune
  src/public.mjs          config, orders, lookup, Pro status, STIX download
  src/admin.mjs           session, orders, subscriptions, customers, audit, CSV
  src/auth.mjs            PBKDF2, TOTP, session HMAC, cookie parsing
  src/repo.mjs            the only SQL; an in-memory fake mirrors it in tests
  src/stix.mjs            STIX 2.1 bundle construction and feed fetch cache
  src/sensors.mjs         authenticated Cowrie ingestion and public sensor feed
  src/validation.mjs      order, lookup, months, and email rules
  src/codes.mjs           order codes and licence keys
  src/settings.mjs        writable settings whitelist and public config
  src/license.mjs         licence shape and salted hash
  src/subscriptions.mjs   expiry extension and status
  src/csv.mjs             formula-neutralised CSV
  test/                   handler, schema, auth, domain, STIX and repo tests
scheduler/
  wrangler.toml           threats-scheduler Cron Trigger every 15 minutes
  src/index.mjs           dispatches update-data.yml
*.html                    static pages, one per public surface
docs/                     contract, payment runbook, design, analysis
```

The API's SQL is confined to `worker/src/repo.mjs`, so every handler is tested
against an in-memory implementation of the same interface. The schema test
applies the real migration to SQLite; `wrangler dev --local` exercises the same
statements against D1 before deployment.

The map polls the project-owned Cowrie API separately from static snapshots.
The sensor feed contains only minute/country counts; it does not publish source
IPs or credentials and does not infer a victim destination. See
`docs/LIVE-SENSOR.md` for the separate-VPS deployment prerequisites.

---

## 4. Data sources

| Source | Script | Output | Cadence | Notes |
|---|---|---|---|---|
| NVD 2.0 | `cve_feed.py` | `cves.json` → `recent` | 2h | Window widens after an outage, capped at 120 days. Paginates to exhaustion and publishes `items_parsed`/`items_available`. |
| CISA KEV | `cve_feed.py` | `cves.json` → `actively_exploited` | 2h | Last 90 days of additions; recent CVEs are cross-flagged `kev: true`. |
| GitHub Security Advisories | `ghsa_feed.py` | `ghsa.json` | 3h | REST API with the job token; ecosystem is preserved. |
| Exploit-DB | `exploitdb_feed.py` | `exploitdb.json` | 4h | Official RSS. |
| CERT-EU | `cert_eu_feed.py` | `cert_eu.json` | 4h | RSS with a tolerant parser. |
| Wiz Cloud Threat Landscape | `wiz_feed.py` | `wiz.json` | 30 days | Analysis, not alerts; the low cadence is deliberate. |
| ProjectDiscovery + curated | `collector.py` | `domains.json` | 6h | Merges `manual.json` by program name; canonical platform enum. |
| ransomware.live | `ransomware_feed.py` | `ransomware.json` | 1h | Attacker-supplied text is truncated; only http(s) URLs are kept. |
| OpenPhish | `phishing_feed.py` | `phishing.json` | 1h | Every URL is defanged before it is written. |
| Microsoft MSRC + Ubuntu | `advisories_feed.py` | `advisories.json` | 4h | Two RSS feeds, per-upstream partial-failure reporting. |
| FIRST EPSS | `epss_feed.py` | `epss.json` | 6h | Scores only the CVE ids in the current window; no bulk archive. |
| Derived | `iocs_feed.py` | `iocs.json` | 1h | Combines phishing and ransomware domains into one indicator list. |
| DB-IP Lite | `ip_country.py` | lookup table | monthly archive | Free CC BY 4.0 country database, cached under `.cache/` and never committed. Downloads the current month, falls back to the previous one. |
| Cloudflare Radar | `radar_feed.py` | `radar.json` | 6h | Attack composition measured across Cloudflare's network. **Keyed**: `CF_RADAR_TOKEN`, an `Account -> Radar: Read` token. Publishes protocol, vector and target-vertical shares plus a `confidence_level`; no geography, because the API groups by dimension and `location` only filters |
| Derived | `live_feed.py` | `live.json` | 1h | Joins the ransomware window and the OpenPhish snapshot: claims keep the country they publish, phishing hosts are resolved and located by registered IP country. Exits non-zero on an empty result; publishes claims alone if the database is unavailable. |

Radar is the only keyed source here, and the exception is deliberate: it is the only
upstream that measures rather than reports, and its token grants read access to
public statistics and nothing else. The rule it does not bend is geography -- see the
`confidence_level` and `location` notes above.

Keyed feeds (URLhaus, ThreatFox, Feodo, DShield) are deliberately excluded. They are either retired upstream, require an abuse.ch Auth-Key, or return empty. See the design record in `docs/superpowers/specs/`.

---

## 5. Scheduling and freshness

Collection is driven by the `threats-scheduler` Worker in `scheduler/`, whose Cloudflare Cron Trigger fires every 15 minutes and calls `workflow_dispatch` on `update-data.yml`. GitHub's own schedule is best-effort and was delivering only a fraction of events, so the workflow keeps three hourly `schedule` entries (`:07`, `:27`, `:47`) as a fallback. Runs that find nothing due are cheap and publish nothing.

The run itself does not use cron arithmetic. It reads `scripts/status.py` and runs a source when:

```
now >= last_success + cadence - 5 minutes
```

The five-minute grace prevents an hourly source from waiting an extra hour because the previous run finished seconds late. A source that has never succeeded is always due.

Each collector runs in its own subprocess with a 900-second timeout. Output is captured, the status entry records duration, HTTP status when available, item count, and the last error line, and `status.json` is rewritten after every source so a crash halfway through still leaves an accurate record.

Freshness rules:

- A source is `stale` when its age exceeds **twice** its cadence.
- `status.json.overall` is:
  - `ok` — no stale source and no recorded error;
  - `degraded` — a non-critical source is stale, or any source has an error;
  - `outage` — the critical source (`cve`) is stale.
- The workflow step *Fail on critical collector outage* exits non-zero when `cve` has never succeeded or is older than 24 hours. Publication happens before that step, so healthy feeds still ship during a partial outage.
- `status.json` describes the instant it was written, and it is written only when a source actually runs. A pipeline that stops entirely leaves the file asserting that everything is fine, so no self-reported verdict can prove the pipeline is alive. The frontend re-derives freshness against the reader's clock and reports a stalled pipeline as its own state; see section 7.

Collectors also fail loudly on invalid data. `NormalisationTally` tolerates a small number of unparseable timestamps (5%, floor 3) so one odd advisory does not destroy a feed, records the failures in the output, and raises once the count looks systematic.

---

## 6. Delivery, validation, and branch protection

### 6.1 The scheduled pipeline

`update-data.yml`:

1. Checks out `main` with `persist-credentials: false`.
2. Resolves a bot token from the GitHub App (`DATA_BOT_APP_ID` + `DATA_BOT_PRIVATE_KEY`) or the PAT fallback (`DATA_BOT_TOKEN`).
3. Runs the due collectors with a read-only job token.
4. Runs `validate_feeds.py --against HEAD --publish-report` even if collection failed. The report is written before the exit code, so a failing run still publishes a verdict that says so.
5. If `data/` changed, commits the snapshot to `automation/data-<UTC>` and opens a PR, or pushes onto the one already-open automation PR. Pushing onto an existing PR overlays the branch's `data/` with the snapshot using `rsync -a --delete --checksum`: content is compared, not size and mtime, because `cp -R` and `git checkout` stamp both trees in the same second and a size-identical feed was otherwise skipped, leaving a feed older than the `last_success` the validator requires it to match. It then enables auto-merge with squash and branch deletion.
6. Fails the run if a critical collector is beyond its hard limit, after publication has been attempted.

The bot identity matters. A PR created with the built-in `GITHUB_TOKEN` does not trigger other workflows, so the required checks would never appear and the PR could never merge. `update-data.yml` warns and skips publication when no bot credential exists rather than opening a permanently blocked PR.

### 6.2 The pull-request gate

`validate.yml` runs on `pull_request` against `main` and on manual dispatch, with `contents: read` and no secrets. It has three independent jobs:

| Job name | What it proves |
|---|---|
| **Feed data** | Fetches the base commit and validates this PR's `data/` against it. Catches an emptied or halved feed, schema drift, bad timestamps, non-canonical enums, demo markers, and cross-file status inconsistencies. |
| **Unit tests** | `node --test assets worker scheduler` — escaping, the API's auth and handlers against the in-memory repository, the D1 schema, STIX shape, and the scheduler contract. 194 tests. |
| **Python tests** | `python3 -m unittest discover -s scripts/tests -t scripts` — normalisation, collectors, status, orchestrator, validator. 171 tests. |

The **Feed data** job also runs `build_schemas.py --check`, which regenerates the
published JSON Schema from the contract table and fails on any difference. Without
it the machine-readable contract would be free to stop describing the gate, and a
schema nobody checks is more trusted than no schema at all.

A fourth **Design detector** job runs Impeccable over the pages and styles. It annotates findings and fails only if the scanner itself cannot run; it is advisory, not required, because taste rules must not override a human. Python tests need no Node and unit tests need no Python, which keeps both fast.

Using `pull_request` rather than `pull_request_target` means fork PRs get a read-only token and no secrets.

### 6.3 The ruleset

`scripts/setup-ruleset.sh` creates or updates `protect-main`:

- target: the default branch;
- enforcement: active;
- `bypass_actors: []` — no account, including the owner, can push around it;
- deletion and non-fast-forward forbidden;
- required linear history;
- pull request required, squash-only;
- required checks: **Feed data**, **Unit tests**, **Python tests**;
- `strict_required_status_checks_policy: false` so an automation PR is not deadlocked every time another data PR lands first.

The script also sets:

- squash-only merges, auto-merge on, delete-branch-on-merge on;
- the default Actions token to read-only and unable to approve PRs;
- Pages to serve `main` / with HTTPS enforced for `threats.top`.

Zero required approvals is deliberate: GitHub does not allow an author to approve their own PR, and a solo-maintained repository would deadlock. The gate is the PR plus the three checks. Raise the count to 1 when a second maintainer exists.

`require_extra_approval_for_unattributed_changes` is explicitly disabled. It defaults to on and would demand a human approval for bot-authored commits, which would make automated data PRs unmergeable.

### 6.4 Snapshot identity and the published verdict

`updated_at` answers when a file was generated. It cannot answer whether anything changed, so a re-fetch of identical data looks like an update and a real change is indistinguishable from one. Every published feed therefore carries a second field, stamped in `feed_io.write_json()` rather than in each collector, because a field a collector can forget is a field that will eventually be missing from one feed:

```
"snapshot_id": "sha256:<first 32 hex of a canonical digest of the payload>"
```

Canonical means sorted keys, `separators=(",", ":")`, ASCII. `updated_at` and `snapshot_id` itself are excluded, so the ID describes content, not the moment of collection. Git history already proves what changed between commits; this proves what a reader is holding right now, which git cannot tell them.

`validate_feeds.py` recomputes the digest from the bytes on disk and fails on any mismatch, importing the collector's own function rather than duplicating it -- a gate that derives identity differently from the producer either rejects every feed or rubber-stamps whatever it was told, and only the second failure is silent.

The same script can emit its verdict as data: `--publish-report` writes the per-feed ID, record count, generation time and error and warning totals, and the workflow commits it alongside the feeds it describes. `status.html` renders that as a "Verify this snapshot" panel and explains how to recompute the digest independently. The destination is a module constant, not a flag: the only legitimate target is the file the status page reads, so there is no path for a caller to steer and no traversal guard for a reviewer to have to trust. Two consequences are deliberate:

- A failing gate still publishes a report, because the write happens before the exit code. The site then says **Gate FAILED** with a count rather than going quiet about the thing it caught.
- The report carries no "rules passed" figure. The checks are functions, not a registered list, so any such number would be a constant presented as a measurement -- and a product whose whole claim is verifiable data cannot put an invented count on its status page.

Where a collector discards input rather than failing on it, the discarded count is published. `phishing.json` carries `dropped: {not_http, duplicate, invalid_hostname, over_cap}`, and the validator requires every value to be a non-negative integer. The values are counts only and never the rejected string: a rejected phishing URL is a live indicator, and routing it into the file through a diagnostic field would defeat the defanging rule the feed exists to enforce. Before this, three separate `continue` paths in `build_items()` were silent, so a collapse in the feed and a change in the rejection rate looked identical to a quiet day.

`status.json` gained `fresh_until`, the instant after which the document describes nothing reliably, derived from the same twice-the-shortest-cadence rule the frontend applies. `assets/app.js:collectionState()` prefers it and falls back to the cadence table for an older file, so a consumer reading the JSON and a reader looking at the page reach one verdict rather than two similar ones.

---

## 7. Frontend

Each page is static HTML with an inline module that fetches its JSON from `/data/`. There is no build step, framework, or bundler.

| Page | Data |
|---|---|
| `index.html` | headline CVE slice, programs, ransomware, status |
| `cves.html` | `cves.json`, `epss.json`, `exploitdb.json`, `cert_eu.json`, `ghsa.json` |
| `programs.html` | `domains.json` |
| `iocs.html` | `iocs.json` |
| `ransomware.html` | `ransomware.json` |
| `map.html` | `live.json` and the separate sensor API; claims and sensor counts are replayed, while phishing hosts remain a latest-snapshot inventory |
| `phishing.html` | `phishing.json` |
| `threats.html` | `wiz.json`, `advisories.json` |
| `status.html` | `status.json`, `validation.json` |
| `saas.html` | static pricing plus `/api/config` for the current price and support address |
| `subscribe.html` | `/api/config`, `/api/orders`, `/api/orders/lookup` |
| `pro.html` | `/api/config`, `/api/pro/me`, `/api/stix` |
| `admin/index.html` | `/api/admin/*`; public HTML, every read and write enforced server-side |

Public pages fetch committed JSON from `/data/`. The three Pro surfaces fetch the API cross-origin with credentials. All upstream strings pass through `esc()` before entering the DOM; the console pages render with `textContent` and never build HTML from input. URLs are validated as `http(s)` on the collector side; defanged indicators are rendered as text, not links. A page whose data fetch fails shows an explicit error state rather than stale or fabricated content.

**Verify this snapshot** is a panel on `status.html` fed by `data/validation.json`: every feed with its content ID, record count and generation time, plus the gate's verdict, and a paragraph telling the reader exactly how to recompute the digest themselves. It is the only place on the site that answers "why should I believe this number" with a procedure rather than a promise. When the report is missing the panel says so and still explains the method, because the absence of the gate's word is not a licence to imply one.

Freshness is judged in two layers, because the two faults are different. `recomputeHealth()` re-derives every source from its own `last_success` against the reader's clock, so a `stale` flag frozen in the file at generation time is never trusted. `collectionState()` then asks the prior question: has `status.json` been rewritten recently at all? Because `run_collectors.py` leaves `data/` untouched when no source is due, a healthy pipeline legitimately lets `generated_at` age, so the limit is twice the *shortest* published cadence -- the smallest value that cannot fire on a working pipeline, and the same rule `status.py` applies to a source rather than a guessed constant. Past it, `frozenNotice()` returns the one wording that `status.html`, `index.html`, and the console rail all show, naming the pipeline instead of a source. That distinction is the whole point: during the 2026-12 publication stall every upstream was answering, and the only verdict that described the fault was "collection is not running".

When collection is frozen the homepage leads with that fact rather than reporting it beside the numbers it invalidates. The four metric cards are the loudest element in the first fold, and a count set in 62px type reads as "current" whatever a corner badge says, so `index.html` puts the alert above the hero entirely, changes the kicker from "Live source monitor" to "Frozen snapshot", stops the `live-pulse` animation -- a "live" pulse on dead data is the site's loudest false claim -- and adds a caption inside the stats grid naming the last collection time, because a reader who scrolls straight to the numbers never sees the banner. An unreadable `status.json` takes the same treatment: the kicker says "Source health unavailable" rather than continuing to claim liveness, because not knowing is not evidence of current.

`healthVerdict()` holds the ordering those surfaces share: a failed publication gate outranks a stalled pipeline, which outranks the per-source verdict, and an absent `validation.json` is silence rather than a pass. Old-but-verified and unverified are different faults, and the graver one must not be explained away by the milder banner sitting next to it. Two copies of an ordering rule is how one page ends up calling a broken gate a stale source while another calls it what it is.

The admin page is `noindex`. Being able to load it grants nothing: the API checks the signed session cookie on every read and the CSRF token on every mutation, and refuses a foreign `Origin` before a handler runs.

---

## 8. The Pro API and the retired Worker

The old `worker/admin.js` authenticated an admin password or an HMAC key and committed `manual.json` and tenant data straight to `main` through a GitHub PAT. That was a second write path that bypassed every check, and the tenant data it wrote was public. It is gone: the file and its tests were deleted, and every legacy `/admin-api/*` route now has no handler and returns the router's 404.

The replacement is `threats-platform-api`, a single Worker on `api.threats.top` with a D1 database named `threats-platform`:

- **Public routes** — `GET /api/health`, `GET /api/config`, `POST /api/orders`, `POST /api/orders/lookup`. Order creation is rate-limited to five per hour per hashed IP, uses a honeypot, and refuses a duplicate `(method, transaction reference)` pair.
- **Sensor routes** — `POST /api/sensors/cowrie/events` accepts authenticated minute/country counts; `GET /api/sensors/events` publishes aggregates and heartbeat status without source IPs or credentials. The feed stays unavailable until a dedicated sensor and Worker secret are configured.
- **Licence routes** — `GET /api/pro/me` and `GET /api/stix`. The licence key is a Bearer credential; only a salted hash and an 8-character prefix are stored. STIX is rate-limited per licence and returns a STIX 2.1 bundle built from the published `cves.json` and `iocs.json`, cached for five minutes at the edge.
- **Admin routes** — sign-in with password and TOTP, orders, subscriptions, customers, audit, stats, settings, and CSV export. Reads need an HMAC-signed 8-hour session cookie; mutations also need the CSRF token issued with that session and a matching `Origin`.
- **Scheduled** — a daily cron deletes unpaid pending orders past the retention window, prunes login attempts and rate-limit windows, removes sensor aggregates older than 30 days, and leaves paid history intact.

Tables: `settings`, `customers`, `orders`, `subscriptions`, `licenses`, `audit_log`, `login_attempts`, `rate_limit`, `sensor_events`, `sensor_status`. All SQL lives in `worker/src/repo.mjs`. Orders store hashed IP and user agent, never raw values; sensor rows contain country/minute aggregates only; no PII is written to logs.

`src/edge.mjs` observes the requests that match no route. `threats.top` is DNS-only -- `dig` returns GitHub Pages addresses and the response says `server: GitHub.com` -- so the project sees nothing about traffic to the public site, and the Cowrie design needs a server this project does not run. `api.threats.top` is the exception: it is proxied, it runs this Worker, and every unmatched request already costs one invocation before its 404 is thrown away. An HTTP request cannot be source-IP-spoofed the way a network-layer packet can, because the handshake must complete, so those discarded requests are the one live, self-owned observation available at zero cost.

The write goes to a Workers Analytics Engine dataset (`edge_observations`), not D1: `writeDataPoint()` is fire-and-forget, the free tier includes 100,000 points a day, and telemetry must not compete with orders and licences for D1's 100,000 rows-written budget. The dimensions are minute, `cf-ipcountry`, a path class from a fixed list, and the method. Never the requested path, for three reasons that are each independently sufficient: a probe can carry a token, publishing the exact strings attackers request is an index of unpatched targets, and a fixed class set is the only thing that makes one week's series comparable with the next. `EDGE_TELEMETRY` is `shadow`, so nothing reads it yet -- the volume of scanning that reaches one obscure API hostname is unmeasured, and a "live attack map" built on a handful of hits a day is precisely the overclaim the rest of this repository is structured to prevent. Promoting it to `public` is a decision to make with numbers in front of it, not a flag to flip.

The two wallets, price, STIX limit, support address, and retention window are D1 settings, editable in the admin panel and audited. Secrets (`ADMIN_PASSWORD_HASH`, `TOTP_SECRET`, `SESSION_SECRET`, `LICENSE_SALT`, `IP_HASH_SALT`) are Worker secrets only. The retired `threats-admin` Worker is still parked at 410 until its secrets are deleted with the owner's approval; it is not part of this codebase's deploy path.

The operator procedure, including on-chain verification, refunds, key rotation, revocation, backup, retention, and incident response, is [`docs/PAYMENTS.md`](docs/PAYMENTS.md). The design record is [`docs/superpowers/specs/2026-10-28-pro-subscriptions-design.md`](docs/superpowers/specs/2026-10-28-pro-subscriptions-design.md). `docs/SAAS-ARCHITECTURE.md` is an earlier exploration and is superseded by both.

---

## 9. Known limitations

1. **RSS-scraped sources are fragile.** Exploit-DB, CERT-EU, Wiz, MSRC, and Ubuntu are website feeds, not contracts. A site-side change breaks them. The empty-feed and schema gates make that loud instead of silent.
2. **Wiz is low-volume by nature.** Thirty-day cadence and an analysis label are honest, not a bug.
3. **NVD is rate-limited.** Unauthenticated access allows five requests per 30 seconds; `NVD_REQUEST_INTERVAL = 7` stays under it. A long outage widens the window up to 120 days.
4. **EPSS is a rolling snapshot.** `epss.json` scores the current CVE window, not the full historical catalogue.
5. **The automation depends on a bot credential.** It is configured as the GitHub App `threats-data-bot`; if the App is uninstalled or its key revoked, collection and validation still run but nothing publishes.
6. **No end-to-end browser test.** `node --test` covers the escaping helper, the API handlers, the schema, and the scheduler contract; it does not prove a rendered page is navigable. Browser QA is manual at 1440 and 390.
7. **No machine-readable JSON Schema.** The contract is enforced in Python and generated into `docs/CONTRACT.md`; a consumer cannot validate without running it.
8. **Payment verification is manual.** There is no on-chain watcher and no price oracle. A wrong-network transfer, a short amount, or a fake token is caught by a human at review time, not by code. Approval latency is a person, not a queue.
9. **One admin account, one role.** TOTP replay is blocked by persisting the accepted step, but there is no per-user identity, no second reviewer, and no way to grant read-only access.
10. **No automatic renewal or dunning.** A customer's subscription simply expires; there is no reminder email and no recurring charge. Renewals are new orders, reviewed the same way.
11. **Pro availability depends on one Worker and one D1 database.** The public site is unaffected by an API outage, but checkout, the Pro console, and the admin panel stop working. There is no multi-region failover.
12. **One maintainer, zero required approvals.** The checks are the gate; there is no second human review.
13. **Pages has no atomic deploy hook.** It builds from `main`, so a merge is live after the Pages build completes, typically within a minute or two. The API is deployed separately with Wrangler and is not part of the Pages build.

---

## 10. Operations

### Check health

`/data/status.json` and `/status.html`. Look at `overall`, then each source's `stale`, `error`, and `age_minutes`.

For Pro, `GET https://api.threats.top/api/health` returns `{"status":"ok","schema":1,"time":"…"}`. Cloudflare observability is enabled for the Worker; `npx wrangler tail threats-platform-api` streams live requests during an incident.

### Deploy the API

From `worker/`:

```bash
npx wrangler d1 migrations apply threats-platform --remote
npx wrangler secret put SESSION_SECRET      # plus the other four, once
npx wrangler deploy
curl -fsS https://api.threats.top/api/health
```

`ADMIN_PASSWORD_HASH` and `TOTP_SECRET` come from `node scripts/admin-credentials.mjs`, run locally by the owner. No secret is written to the repository, a chat, or an issue. The full checklist and rotation effects are in [`docs/PAYMENTS.md`](docs/PAYMENTS.md) §2 and §13.

### Review a payment

Sign in at `admin/`, open **Orders**, filter to `pending`, and verify the transfer on the explorer named in [`docs/PAYMENTS.md`](docs/PAYMENTS.md). Approve with a month count, or reject with a required note. A new subscriber's licence key is shown once; a renewal keeps the existing key.

### Back up or restore D1

```bash
cd worker
npx wrangler d1 export threats-platform --remote --output ./backup.sql
npx wrangler d1 time-travel info threats-platform --remote
```

The export contains buyer PII: never commit it. Time Travel keeps 30 days of history. Restore replaces the whole database at the chosen bookmark; prefer a targeted correction through the panel for a single bad row.

### Force a collection

Run *Update Threat Data* with:

- `feeds=auto` — only sources whose cadence is due;
- `feeds=all` — every source;
- `feeds=cve,phishing` — a specific list.

### Change program scope by hand

Edit `data/manual.json`, run `python3 scripts/dev.py sync --feed domains`, and open a PR. Nothing writes `manual.json` automatically.

### Roll back

Revert the offending PR. Because `data/` is committed history, any prior snapshot is recoverable, and the next scheduled run will regenerate forward from the reverted state.

The Worker is deployed separately: reverting a Worker PR restores the previous code only after `npx wrangler deploy` from the reverted commit. D1 data is not part of the revert. If a bad change wrote subscription state, export the table first, then correct it through the panel or a targeted statement.

### Re-apply protection

```bash
bash scripts/setup-ruleset.sh
```

It is idempotent and prints the verified ruleset, merge settings, token permissions, Pages state, and whether bot credentials exist.

---

## 11. Documentation policy

A feature is not done until this file, the contract, and the constraints file reflect it. The contract is generated from the same table the validator enforces, so it cannot drift; the other two are reviewed in the same pull request as the change.

The same rule now extends to the machine-readable form. `data/schema/` is generated by `scripts/build_schemas.py` importing `CONTRACT` and `FEED_SPECS` from the validator rather than restating them, and the `Feed data` check regenerates and compares. Three things follow from that and are worth stating plainly, because each is a way a generated artefact can lie:

- **The schemas are stricter than the gate.** `additionalProperties: false` means a collector that starts publishing an undeclared field fails CI. That is the point: the gate only ever checked that declared fields were *present*, never that undeclared fields were *intended*. Writing this found two real holes that had been invisible for months -- `ecosystem` on every GitHub advisory, and `critical`, `feeds`, `duration_ms` and `age_minutes` on every `status.json` entry.
- **A passing schema is not a passing publication.** Rules JSON Schema cannot express -- cross-field arithmetic, the defanging requirement, the against-base regression check -- are listed per file in `data/schema/index.json` under `gateOnly`, so a consumer is never told a schema check is equivalent to the gate. They are not schema keywords: ajv strict mode, which is its default, refuses to compile a document carrying vocabulary it does not know, so the notes live in a file that is data rather than in the contract a validator parses.
- **The schemas must compile where a reader is.** An independent check with ajv 8 -- the most common implementation, which defaults to strict mode -- rejected the first three drafts: custom `x-*` keywords, `format: "uri"` without the formats plugin, and a `\#` escape that is invalid in JavaScript unicode regexes. All three were real adoption failures invisible to every check in this repository, because the subset validator used in tests is lenient in exactly the ways ajv is not. So schemas now carry only dialect keywords, the URL rule is a pattern rather than a format, and non-schema metadata -- `gateOnly`, `recordTypes`, `privateFields` -- lives in `index.json`, which is data. A test asserts the keyword set at the root of every schema stays inside the dialect.
- **Nothing here is a hand-maintained copy.** The extras tables in `build_schemas.py` are the only new declarations, and `tests/test_build_schemas.py` validates the real committed corpus against the real generated schemas, so an incomplete table fails rather than quietly under-documents.
