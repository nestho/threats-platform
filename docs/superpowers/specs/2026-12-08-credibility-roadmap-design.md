# Making threats.top more credible

**Design document and prioritised roadmap**
Goal: credibility of the free data. Constraint: Cloudflare free tier only, no new paid services, no VPS.
Prepared 2026-12-07 (23:40 UTC / 03:10 local, UTC+03:30).

**Status: partially executed.** P0 and P1.3 shipped (#333, #336). P2 is deployed in
shadow mode with its volume gate still open. P3 and P4 are deliberately not built.
Section status is annotated inline; the reasoning below is unchanged from review.

---

## 1. The thesis

Your product is not a threat feed. There are hundreds of those. Your product is **a threat feed whose every number is defensible** — collected from named upstreams, gated by a validator that is also the contract, published as git history so any past state is recoverable, and refusing to invent geography or fill gaps with placeholders.

That property is almost entirely **invisible today**. A reader cannot tell that `data/cves.json` passed 20 schema and provenance rules before shipping, cannot prove the bytes they hold are the bytes you published, cannot tell whether a timestamp is when the CVE was disclosed or when you fetched it, and cannot see how many rows a collector dropped on the way in. Meanwhile the page literally titled "Live map" is a one-hour-old replay, and the observation layer behind it has never been deployed.

So the highest-value credibility work is not acquiring more data. It is **making the rigour you already have verifiable by a stranger**, and then — second — acquiring at least one signal that you observe yourself rather than republish.

Order matters. Section 9 sequences it that way.

---

## 2. Ground rules this design respects

Pulled from `CONSTRAINTS.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, and enforced against the live system:

- No demo, sample, or placeholder data. A missing feed is an error state.
- No invented geography; no source-to-destination arcs unless a feed genuinely records origin.
- Zero runtime dependencies on the public site: stdlib Python, static HTML, ES modules, no build step, no bundler.
- `data/*.json` is the database and the audit trail. Never gitignored, never rewritten.
- No direct path to `main`. Everything arrives as a PR passing **Feed data**, **Unit tests**, **Python tests**.
- Subscription PII never enters git.
- Spend: Cloudflare free tier. No VPS, no keyed upstreams, no paid APIs.

Anything in this document that would violate one of these is called out as a trade-off rather than quietly proposed.

---

## 3. Verified current state

Not inferred from docs — measured.

| claim | evidence | status |
|---|---|---|
| Public site is served by GitHub, **not** Cloudflare | `dig A threats.top` → `185.199.109-111.153`; `server: GitHub.com`, `x-github-edge-region: fra` | **confirmed** |
| Cloudflare zone `threats.top` exists but is DNS-only | zone `8efe2d5b…`, status active, plan "Free Website"; no proxied record resolves the apex to CF | **confirmed** |
| `api.threats.top` **is** proxied and Worker-served | `dig` → `188.114.96.3`; `server: cloudflare`, `cf-ray: …-FRA` | **confirmed** |
| The map's live sensor layer is not deployed | `GET /api/sensors/events` → **404**; `POST /api/sensors/cowrie/events` → **404** | **confirmed** |
| The sensor tables do not exist remotely | `wrangler d1 execute … --remote` → `no such table: sensor_events` | **confirmed** |
| Cause | last API Worker deploy `2026-10-28T22:11Z` (`a9f104c0`); `worker/src/sensors.mjs` merged `2026-11-15` (`9a968e7 #178`) | **confirmed** |
| The map is honest about it | `map.html:886` renders *"Project sensor feed unavailable (HTTP 404); new SSH observations cannot be confirmed."* | **confirmed** |
| Admin auth is **not** broken by the undeployed-looking PBKDF2 fix | `POST /api/admin/login` → clean `401 invalid_credentials`; deploy timestamp is 14 s after the fix commit | **confirmed** |
| Free plan includes Durable Objects | Workers pricing: *"Durable Objects are available both on Workers Free and Workers Paid"* — **SQLite-backed only** on Free | **confirmed** |
| Free plan includes Workers Analytics Engine | 100,000 data points written/day, 10,000 read queries/day; *"you will not be billed for your use"* | **confirmed** |
| Radar API is free to any CF account | Custom Token, *Account → Radar → Read* | **confirmed** |
| Queues free tier is thin | 10,000 operations/day, 24 h retention, non-configurable | **confirmed** |

**Consequence.** "Cloudflare free tier only" does **not** rule out streaming — DOs and Analytics Engine are available. It rules out exactly one thing: **a machine you control that accepts inbound connections.** There is no SSH honeypot, no SMTP honeypot, no packet capture. Which means self-owned *network* observation is off the table, and the design has to find the observation that is still available.

Section 6.2 argues that observation exists, and you are already discarding it.

---

## 4. Where credibility leaks today

Ranked by (impact × how cheaply it is fixed). Each one is a measured fact, not a hypothesis.

### L1 — No snapshot identity. Nothing can be verified. *(high impact, trivial fix)*
There is no content hash anywhere in the published data. `feed_io.py` uses sha256 only for record IDs. Two consumers holding "the 23:18Z snapshot" cannot prove they hold the same bytes, and you cannot prove to anyone that what they fetched is what you published. For a product whose entire claim is *defensible numbers*, this is the single cheapest missing guarantee.

### L2 — The validator's verdict is invisible to readers. *(high impact, small fix)*
`validate_feeds.py` enforces ~20 rules — schema, provenance, timestamps, enums, URL schemes, defanging, sentinels, status cross-consistency, demo markers, NVD completeness — and its output goes to GitHub Actions annotations and stdout. A reader sees none of it. You are running a stronger gate than most commercial feeds and showing a "last updated" timestamp like everyone else.

### L3 — Item provenance is inconsistent, so "when" is ambiguous. *(high impact, medium fix)*
Measured across four feeds:

| feed | item keys | upstream time | our fetch time |
|---|---|---|---|
| `phishing.json` | `collected_at`, `host`, `id`, `url_defanged` | — | `collected_at` ✔ |
| `ransomware.json` | `discovered`, `published`, `claim_url`, `country`, `group`, `victim`, … | `published` | — ✘ |
| `cves.json` | `published`, `cvss_version`, `score`, `severity`, `kev`, `link`, … | `published` | — ✘ |
| `live.json` | `ts`, `country`, `host`, `kind`, `group`, `sector`, `id` | `ts` | — ✘ |

`cves.json`'s `published` is NVD's disclosure time. It is **not** when you learned it. A reader who conflates the two will date a detection to the wrong day — and if you are ever asked "when did you first publish this?", the honest answer is "in a commit, probably", which is a worse answer than the git history actually supports.

### L4 — The most honest field in the system is used by one collector. *(medium impact, trivial fix)*
`ransomware.json` publishes `normalisation_failures`, and `NormalisationTally` exists precisely so that "one odd row" is distinguishable from "upstream changed the format". That field is a trust signal nobody else gets to see. Surfacing "we dropped 3 of 51 advisories because the date was unparseable" is the kind of admission that makes everything else believable.

### L5 — "Live map" is an hourly replay. *(high impact for the brand, no cheap fix)*
`map.html` is item 05 in the rail, titled *Live map*, rendering `data/live.json` (`updated_at 2026-12-07T23:18:32Z`, 331 events, cadence 60 min) plus a replay timer. The genuinely live component 404s. The page is scrupulously honest in its fine print and unambiguously ambitious in its title. Either the data becomes live or the label changes; the gap between them is the leak.

### L6 — No machine-readable contract. *(medium impact, medium fix)*
`CONSTRAINTS.md` open decision #2 already names this. The contract lives in Python and is generated into `docs/CONTRACT.md` prose. A consumer cannot validate your data with their own tools without running your code. Every credible data product publishes a schema.

### L7 — Contract shape is not uniform. *(low impact, trivial fix)*
`status.json`'s `sources[].url` is a **string** for some sources (`ghsa`, `exploitdb`, `cert_eu`, `ransomware`, `domains`, `epss`) and an **array** for others (`cve`, `advisories`, `iocs`, `live`). Consumers must branch on type. `live.json` uses `events`, `cves.json` uses `recent`/`actively_exploited`, `domains.json` uses `programs`. Defensible per-file, but it makes generic tooling awkward.

### L8 — `overall` is still a self-report in the data. *(low impact, small fix)*
The UI now re-derives freshness and names a stalled pipeline (#323). The **file** still contains a `stale`/`overall` verdict computed at generation time, so anyone consuming the JSON directly inherits the lie the UI no longer tells.

---

## 5. The strategic idea

### You observe nothing — except one place, where you already observe a lot

The public site is behind GitHub. You see no requests, no countries, no paths, no volumes. That is why the map has nothing real to show and why a VPS was the obvious answer.

But `api.threats.top` is a **Cloudflare-proxied hostname running your Worker, today, right now.** Every request to it executes your code. Among them are the ones that match no route — and those produce a 404 that is thrown away.

Those 404s are a genuine, present-tense, self-owned observation stream:

- **Real.** Someone's TCP connection reached your edge. Unlike layer-3 attack telemetry, an HTTP request cannot be source-IP-spoofed — the three-way handshake must complete. Cloudflare's `cf-ipcountry` is a registration-based estimate, but the *event* is not.
- **Yours.** Not republished from an RSS feed you do not control.
- **Live.** Sub-second, at the moment it happens.
- **Free.** It already costs you one Worker invocation. Recording it costs one `writeDataPoint()`, which is fire-and-forget and outside the request's critical path.
- **Interesting.** The unmatched paths are exactly the automated exploitation vocabulary: `/.env`, `/wp-json`, `/cgi-bin/`, `/.git/config`, `/phpmyadmin/`, `/actuator/env`, `/server/status`. Aggregated by country and minute, that is a truthful picture of indiscriminate scanning hitting a threat-intelligence API.

This is not a honeypot in the SSH sense. It will not credential-capture, and the volume is one hostname's share of the internet's noise, not a global count. **Say precisely that in the UI** — "requests observed at our own API edge" — and it is the most honest live panel on the site. Oversell it as "global attacks" and you have destroyed the exact asset this document is about.

The privacy model you already built for Cowrie maps onto it unchanged: minute + country + aggregate count, no source IP, no full path (a normalised *class* only), 30-day retention. `docs/LIVE-SENSOR.md` and `worker/src/sensors.mjs` already enforce that shape; this reuses it rather than inventing one.

**Measure before publishing.** Add a shadow counter that writes aggregates but exposes nothing, run it a week, and look at the daily volume. If it is a handful of requests a day, the honest move is to fold it into the status page rather than give it a map layer. If it is thousands, you have a product differentiator. Nobody knows which yet, and finding out costs one PR.

---

## 6. System design

### 6.1 Provenance layer (backend)

**Uniform item timestamps.** Every collector sets `retrieved_at` (UTC, second precision, ISO-8601 `Z`) on every item it writes, alongside the upstream's own field, which keeps its existing name (`published`, `discovered`, `collected_at`). The UI then distinguishes *happened* from *learned*.

**Snapshot identity.** Add to every feed envelope:

```jsonc
{
  "schema_version": 1,
  "updated_at": "2026-12-07T23:18:32Z",
  "snapshot_id": "sha256:1f3c…",        // new
  "source": "...", "source_url": "...",
  "normalisation_failures": 0,          // promoted from ransomware-only
  "counts": { "items": 1633 }           // new, so totals need no arithmetic
}
```

`snapshot_id` is sha256 over a canonical serialisation of the payload **excluding** `updated_at` and `snapshot_id` itself. Canonical = sorted keys, fixed separators, no trailing whitespace — implemented once in `feed_io.py`, reused by the validator.

Properties that follow from it:
- A reader can verify what they hold.
- Two runs producing identical content produce identical IDs, so `updated_at` churn stops looking like a data change.
- The git history becomes queryable by identity: "which snapshot first contained CVE-2026-…?" has an answer.
- `data/index.json` can become a real changelog of snapshot IDs, giving you a public "what changed" surface for free.

**Publish the gate.** `validate_feeds.py --json` emits a machine-readable report; the workflow commits `data/validation.json` next to the feeds:

```jsonc
{
  "generated_at": "2026-12-07T23:18:40Z",
  "checked_against": "9f2c…",
  "feeds": { "cves.json": { "snapshot_id": "sha256:…", "rules_passed": 21, "warnings": 0, "errors": 0 } },
  "overall": "valid"
}
```

Then render it. A badge that says *"this snapshot passed 21 checks at 23:18Z"* is a trust artefact no competitor at your price point has, and it costs a flag and a fetch.

**Derive `overall` at read time in the file too.** Either drop the self-reported `stale`/`overall` from `status.json` and let consumers compute it, or add `status.json:fresh_until` (the UTC instant after which the document should be considered untrustworthy). The second is a one-line change and preserves compatibility.

### 6.2 Edge observation service (new, the strategic piece)

**Collect.** In the Worker router's no-match branch, before returning 404:

```
writeDataPoint({
  blobs:   [ country, pathClass, method ],     // no IP, no raw path
  doubles: [ 1 ],
  indexes: [ minuteBucket ]
})
```

`pathClass` is a normalised bucket from a fixed table (`env-file`, `admin-panel`, `vcs-path`, `cgi`, `cms-path`, `probe`, `other`) — never the raw path, so the dataset cannot become an index of what attackers are looking for, and cannot leak a path a legitimate client was probing.

**Store.** Workers Analytics Engine, not D1. Reasons: `writeDataPoint()` is non-blocking and needs no await; 100k points/day free and currently unbilled; time-series aggregation is what the dataset is *for*; and it keeps D1's free 100k rows-written/day entirely for orders and licences, where write contention actually matters.

**Serve.** `GET /api/edge/observations?hours=24` → minute/country/class aggregates plus `sensor_configured`, `last_seen`, `window_hours`, and a `note` stating what it is and is not. Same envelope discipline as the feeds. Cache 5 minutes at the edge, matching the STIX pattern already in `stix.mjs`.

**Contract.** Add the rule to `validate_feeds.py` and the shape to `docs/CONTRACT.md`.

**Kill switch.** A Worker variable `EDGE_TELEMETRY=off` that stops both writes and serving, so this can be turned off without a deploy.

### 6.3 Radar as a confidence-bearing source

Radar is the one upstream that ships **its own confidence level** (`meta.confidenceInfo.level`, below 5 meaning Cloudflare has thin data for that location or AS). No RSS feed you scrape gives you that. For a credibility product, a source that grades itself is unusually good.

Two uses:
1. **Attack-source geography.** `radar/attacks/layer3/summary` and `/timeseries_groups` filter by source location. The docs' caveat is essential and must be displayed, not footnoted: for network-layer attacks attribution uses **the data centre's location, because of IP spoofing**, and the source location "can be very different to the location of the human orchestrator". So it renders as *observed at Cloudflare's edge in country X* — never as *the attacker is in X*.
2. **Cross-check.** Radar's bot/human classification and traffic trends are a sanity signal for the edge observations in 6.2.

Collector: `scripts/radar_feed.py`, stdlib `urllib`, cadence 1 h, token as a GitHub Actions secret.

**This is the one place the design bends a stated rule.** `CONSTRAINTS.md` says *"no publishable feed records attacker origin"* and therefore no arcs, and `CONTRIBUTING.md` says *"never add a keyed source without a documented secret path through Actions"*. Radar does record origin, with a caveat, and it needs a token. The token path is already documented and identical to the existing GHSA job-token pattern, so the keyed-source rule is satisfiable. The arcs rule is **not** automatically satisfiable: an origin country with a documented spoofing caveat is still not a victim destination. Recommendation: import Radar as a **source-side heat layer with the caveat rendered inline**, and keep the no-arcs rule intact. If that feels like a loophole, leave Radar out — 6.2 alone still gives you something you observe yourself.

### 6.4 Streaming — available, and I'd still defer it

Free tier does support it: SQLite-backed Durable Objects are included (100k requests/day, 13k GB-s duration/day), and Workers can stream `text/event-stream`.

Architecture if/when: one `Broadcaster` DO class holds subscriber sockets; the Worker's `fetch` upgrades to a WebSocket or opens SSE; ingest publishes to the DO; the 60 s poll in `map.html:1125` stays as the fallback so a dropped stream degrades to polling instead of blanking the canvas.

Why defer:
- It is a **latency** improvement on a page whose problem is **provenance**. Streaming a republished hourly snapshot faster does not make it more true.
- Free plan gives 10 ms CPU per invocation and 100k requests/day. Long-lived streams are fine on wall-clock but need measuring against your actual limits before committing. **Not confirmed** — verify the current free-plan limits for long-lived responses before building.
- Once 6.2 exists, streaming has something worth streaming. Before then it is a solution looking for a dataset.

Put it after the edge sensor, not before.

---

## 7. Frontend design

Credibility on the surface is about **making the claim match the evidence, at a glance**.

**7.1 Provenance affordance on every number.** Each table row gets an inline `as of` and a title attribute carrying `snapshot_id` prefix + `retrieved_at`. Not a modal, not a tooltip hunt — the timestamp is next to the figure it describes.

**7.2 Happened vs learned.** Where both exist, render both, labelled: *disclosed 21:04Z · fetched 23:18Z*. This is the L3 fix made visible, and it is the single change most likely to make a security engineer trust you.

**7.3 Validation badge.** One component, reused on every page footer: *"Snapshot `1f3c…` passed 21 checks at 23:18Z"* linking to `data/validation.json`. Built from L2.

**7.4 Dropped-row transparency.** Where `normalisation_failures > 0`, say so on the page: *"3 of 51 upstream rows were dropped: unparseable date."* Currently invisible everywhere despite being computed.

**7.5 The map's three classes, in three glyphs.** Today the distinction between *observed by us*, *asserted by a leak site*, and *where the hosting IP is registered* lives in prose. Encode it in the mark shape and the legend, because a map is read before its caption. With 6.2 you finally have a fourth and best category: **seen at our own edge**.

**7.6 Honest liveness.** A `LIVE` / `REPLAY` / `SNAPSHOT` state that is impossible to miss, plus a data-age chip on the canvas itself rather than in the meta bar. `assets/live-map.js:212` `ingestState()` already distinguishes not-configured / configured-and-quiet / reporting — keep that three-way honesty when anything becomes real. Rename the page if the data does not become live; do not rename it if it does.

**7.7 A "what this cannot tell you" panel.** Counter-intuitive, and the strongest credibility move available to a data product: a short, always-visible list — no attacker identity, no victim inference, country means IP registration, phishing hosts are an inventory not sightings, Wiz is monthly analysis. You already believe all of this and have written it down; publishing it as a UI element converts a defensive posture into a trust asset.

**7.8 Cite-this.** Each record gets a copyable citation with `as of` and snapshot ID. Cheap, and it is how data gets linked to rather than copied from.

**Accessibility constraints carried through:** text is never secondary to colour; new regions keep `role="status"` + `aria-live="polite"`; nothing requires hover to read provenance (keyboard-focusable, or inline by default); `prefers-reduced-motion` freezes any live pulse while leaving the numbers readable. Per `ACCESSIBILITY.md`, WCAG 2.2 AA.

---

## 8. Data model additions

```
Workers Analytics Engine dataset  edge_observations
  blobs:   [ country (ISO alpha-2), path_class, method ]
  doubles: [ count ]
  indexes: [ minute_bucket ]           -- one index only, per AE's current rule
  retention: account default; served window capped at 168 h like the Cowrie feed

D1 (unchanged, still the only place PII lives)
  sensor_events / sensor_status        -- created by migration 0002, still unused
                                         until a VPS exists. Deploying 0002 is optional
                                         and should not be conflated with 6.2.

data/ (committed, public, auditable)
  + validation.json                    -- machine-readable gate report
  + index.json                         -- snapshot_id changelog
  + edge.json                          -- if the edge feed is published as static too
  * every envelope gains snapshot_id, counts, normalisation_failures
  * every item gains retrieved_at
```

No new database, no new service, no new vendor. One dataset binding and two committed files.

---

## 9. Prioritised roadmap

Effort is in PR-sized units, not days. Every P-item's acceptance criterion is expressible as a validator rule or a unit test, which is how this repo already decides "done".

### P0 — Make the existing rigour visible. No infra, no new sources. **SHIPPED (#333, #336)**
| # | change | fixes | acceptance |
|---|---|---|---|
| 0.1 | `snapshot_id` via canonical sha256 in `feed_io.envelope()` | L1 | validator rejects an envelope without a well-formed, recomputable ID |
| 0.2 | `validate_feeds.py --json` → commit `data/validation.json` | L2 | file exists, `overall: valid`, and CI fails if it disagrees with the run |
| 0.3 | Validation badge + `snapshot_id` in page footers | L2 | rendered on all 14 pages; string asserted in `app.test.mjs` |
| 0.4 | Promote `normalisation_failures` to all collectors; render when > 0 | L4 | every feed carries the field; a page shows it when non-zero |
| 0.5 | `retrieved_at` on every item, all collectors | L3 | validator requires it; `happened vs learned` renders on CVEs and ransomware |

P0 is the whole argument of this document in five PRs: **nothing new is learned, and everything becomes checkable.**

### P1 — Contract and consumer surface.
| # | change | fixes | acceptance |
|---|---|---|---|
| 1.1 | Emit `data/schema/*.json` from the validator's own tables | L6 | `--print-contract` also writes schemas; CI diffs them against `docs/CONTRACT.md` |
| 1.2 | Normalise `sources[].url` to always-array | L7 | validator enforces; existing consumers unaffected because it is additive-first, replace-second |
| 1.3 | `status.json:fresh_until` | L8 | UI and consumers have a deadline that does not depend on their clock |
| 1.4 | `data/index.json` snapshot changelog | L1 | "which snapshot first contained X" is answerable from a committed file |

### P2 — The edge sensor. The strategic bet. **SHADOW MODE DEPLOYED, GATE OPEN**
| # | change | acceptance |
|---|---|---|
| 2.1 | **Shadow mode**: write AE points, serve nothing, one week | a count of daily observations, reviewed before 2.2 exists |
| 2.2 | `GET /api/edge/observations` with the honest `note` | no raw path, no IP, country+minute+class only; `sensors-api.test.mjs`-style tests |
| 2.3 | Map layer 4: *observed at our own edge*, distinct glyph | legend names the source of every mark; no arcs; age chip on canvas |
| 2.4 | Kill switch `EDGE_TELEMETRY` | off without a deploy |

**Decision gate at 2.1 → 2.2.** If volume is trivial, publish it as a status-page statistic instead of a map layer. Publishing a near-empty "live" panel is a credibility loss larger than the gain from having one.

### P3 — Radar, if you accept the caveat. **NOT BUILT** — needs an `Account → Radar → Read` API token as an Actions secret.
| # | change | acceptance |
|---|---|---|
| 3.1 | `scripts/radar_feed.py` + Actions secret | cadence 1 h; confidence level stored and displayed; terms in README |
| 3.2 | Source-side heat layer with inline attribution caveat | the data-centre caveat is on the canvas, not only in the caption |

### P4 — Streaming. **NOT BUILT**, deliberately: gated on P2's measured volume.
| # | change | acceptance |
|---|---|---|
| 4.1 | SSE from the Worker, SQLite-backed DO fan-out | 60 s poll remains the fallback; a dropped stream degrades, never blanks |
| 4.2 | Free-plan limit measurement under real load | documented request/CPU cost per concurrent viewer |

---

## 10. Explicit non-goals

- **No VPS honeypot.** Out of budget by your own constraint. If that changes, `docs/LIVE-SENSOR.md`, `worker/src/sensors.mjs`, migration 0002 and `scripts/cowrie_forwarder.py` are already written and tested — the Cowrie path becomes a provisioning task, not a design task.
- **No keyed commercial feeds.** Keeps the no-auth public-data principle and the secret surface where it is.
- **No framework, bundler, or build step** on the public site.
- **No attacker identity claims, no victim inference, no source→destination arcs** from feeds that do not record both endpoints. Radar's origin field does not change this rule.
- **No rewriting of `main`.** Protected, force-push forbidden, and `data/` history is the audit trail.
- **No "live" label on data that is not live.** If P2 does not clear its gate, the honest move is to rename the page.

---

## 11. Open decisions

1. **Volume of edge observations.** Unknown. P2.1 exists to find out before anyone builds UI for it.
2. **Radar: worth the caveat?** It is the only free source with origin geography and self-reported confidence, and it is the only one that strains a written rule. Your call, and it is a reasonable call either way.
3. **Does `snapshot_id` churn the git history?** No — IDs change only when content changes, and unlike `updated_at` they are stable across re-collection of identical data. Worth confirming against one week of real commits before P0.1 merges.
4. **Where provenance is displayed.** Inline for `happened vs learned`; footer for snapshot ID; hover only as a supplement. A hover-only affordance is not accessible and not verifiable in a screenshot.
5. **Second maintainer.** Still zero required approvals, still one human plus a bot. Several proposals here (schemas, validation reports, a public "limitations" panel) are exactly what a reviewer would ask for. Not a blocker; worth naming.

---

## 12. Appendix — reproduce every claim above

```bash
# Public site is GitHub-served, API is Cloudflare-served
dig +short A threats.top @1.1.1.1
curl -sI https://threats.top/            | grep -iE '^(server|cf-ray|x-github)'
curl -sI https://api.threats.top/api/health | grep -iE '^(server|cf-ray)'

# Sensor layer is not deployed
curl -s -o /dev/null -w '%{http_code}\n' 'https://api.threats.top/api/sensors/events?hours=72'
cd worker && npx wrangler d1 execute threats-platform --remote \
  --command 'SELECT COUNT(*) FROM sensor_events'

# Deployment vs merge dates
npx wrangler deployments list                       # last deploy 2026-10-28T22:11Z
git log -1 --format='%h %ad %s' -- worker/src/sensors.mjs   # merged 2026-11-15

# Item provenance and envelope shape
python3 -c "import json;d=json.load(open('data/cves.json'));print(sorted(d['recent']['items'][0]))"
git grep -n 'sha256\|snapshot_id' -- scripts/ | head

# Cloudflare free-plan entitlements
# developers.cloudflare.com/workers/platform/pricing/   (Durable Objects: free, SQLite-backed)
# developers.cloudflare.com/analytics/analytics-engine/pricing/  (100k points/day, unbilled)
# developers.cloudflare.com/radar/get-started/first-request/     (Account → Radar → Read)
```
