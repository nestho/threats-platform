# Constraints

_Last reviewed: 2026-10-29; amended 2026-12-08 for the pipeline-stall rule, snapshot identity, dropped-row accounting and the published gate verdict, and to correct the test counts to the numbers the suites actually report. Companion to [`ARCHITECTURE.md`](ARCHITECTURE.md) (what the system is), [`docs/CONTRACT.md`](docs/CONTRACT.md) (the public data shape), and [`docs/PAYMENTS.md`](docs/PAYMENTS.md) (the Pro runbook). This file is the quality bar: what "good enough to publish" means, with the command that produces each verdict._

**Status: enforced.** `main` is protected by the `protect-main` ruleset with no bypass actors. Every change, including scheduled data, arrives as a pull request that must pass **Feed data**, **Unit tests**, and **Python tests**. The default Actions token is read-only, and Pages serves `threats.top` over enforced HTTPS.

Unlike the 2026-09 version of this file, these are no longer advisory: a direct push to `main` is rejected by GitHub, not just discouraged by convention.

---

## Floor (always enforced)

- No suppression comments: `# noqa`, `# type: ignore`, `# nosemgrep`.
- No unimplemented stubs: `raise NotImplementedError`, bare `except:`, or `except: pass` that converts a failure into silence.
- No skipped or deleted tests without a reason in the commit message.
- No secrets in source. Bot credentials live in GitHub Actions variables and secrets; Worker secrets live in Cloudflare and are set by the owner. No password, TOTP seed, session key, licence salt, or database export enters git.
- **Every collector exits non-zero on failure.** A zero exit means the file is valid, and the validator is what decides validity.
- **No demo, sample, or placeholder data.** A missing feed is an error state, not a reason to render invented rows.
- **No invented geography.** The live map places only records whose feed carries a country. Phishing hosts are placed by the registered IP country (DB-IP Lite) and labelled as hosting, never as attacker origin. There are no source-to-destination arcs, because no publishable feed records attacker origin.
- **Subscription data never enters git.** Orders, names, emails, phone numbers, transaction references, and licence hashes live only in D1; the repository holds code, seeds, and public feeds.
- **No card data and no payment processor.** Payment is a crypto transfer verified by a human; nothing in the UI collects a card, bank, or wallet seed.
- This file does not get weakened to make a change pass.

---

## Enforced with numbers

| Dimension | Rule | Checked by | Runs at |
|---|---|---|---|
| **Feed completeness** | A feed must not drop from N>0 items to 0 | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Feed regression** | A feed must not lose >50% of its items versus the base commit | `python3 scripts/validate_feeds.py --against <sha>` | cron **+ PR** |
| **Feed schema** | Every record matches the contract in the validator | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **NVD completeness** | `items_parsed` == `items_available` | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Provenance** | Every feed carries `source`, `source_url`, `updated_at`, `schema_version` | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Timestamps** | Every date is ISO-8601 UTC (`Z`) or date-only | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Enums** | `platform`, Wiz `type`, and vendor are canonical | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Schema version** | `schema_version` equals the expected version for that file | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **URL schemes** | Published links are `http(s)`; `javascript:` and relative payloads are rejected | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Defanging** | Published phishing and ransomware URLs start `hxxp` | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Sentinels** | No `"Unknown"` standing in for a null | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Status consistency** | `status.json` item counts, timestamps, and `overall` agree with the feeds | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Pipeline stall** | The UI never trusts a published `stale` or `overall` flag, and reports a `status.json` older than twice the shortest cadence as collection stopped rather than as a late source | `node --test assets` | **PR**, local |
| **Snapshot identity** | Every feed's `snapshot_id` equals a digest recomputed from the bytes on disk, over the payload excluding `updated_at` | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **Dropped-row accounting** | A collector that discards input publishes the count per reason, and the field may hold no string — a rejected indicator must not reach the file through a diagnostic | `python3 scripts/validate_feeds.py` + `python3 -m unittest tests.test_collectors` | cron **+ PR** |
| **Gate verdict is data** | `data/validation.json` is committed beside the feeds it describes, written before the exit code, and rendered by `status.html`. If it cannot be read, the page says so and clears the table rather than leaving a loading placeholder on screen | `node --test assets` | **PR**, local |
| **No verdict churn** | A re-run that concludes the same thing does not rewrite the report, so a scheduled gate cannot open a pull request containing only its own timestamp | `python3 -m unittest tests.test_validate_feeds` | **PR**, local |
| **Health precedence** | One rule decides what the rail and the homepage say: a failed publication gate outranks a stalled pipeline, which outranks the per-source verdict, and an absent report is silence rather than a pass | `node --test assets` | **PR**, local |
| **Machine-readable contract** | `data/schema/*.json` is regenerated from the validator's own `CONTRACT` table and must match byte-for-byte; the published corpus must satisfy the published schemas | `python3 scripts/build_schemas.py --check` + `python3 -m unittest tests.test_build_schemas` | **PR**, local |
| **Schemas are portable** | Every schema compiles under a strict-mode validator: only dialect keywords, no custom extensions, no unregistered `format`, and regexes valid in JavaScript unicode mode | `python3 -m unittest tests.test_build_schemas` | **PR**, local |
| **Edge observation privacy** | Unmatched-request telemetry records minute, country, method and a class from a fixed list only: never the requested path, never an IP, never a payload a probe carried -- and a telemetry failure cannot turn a 404 into a 500 | `node --test worker` | **PR**, local |
| **Demo data** | No demo markers in feeds or public HTML | `python3 scripts/validate_feeds.py` | cron **+ PR** |
| **XSS: escaping** | `esc()` emits no raw `< > " '` and is injective | `node --test assets` | **PR**, local |
| **Admin auth** | Admin routes reject a missing or tampered session, a missing CSRF token, a foreign Origin, and a replayed TOTP step | `node --test worker/test/admin-api.test.mjs worker/test/auth.test.mjs` | **PR**, local |
| **Licence checks** | A missing, malformed, revoked, or expired licence is refused; STIX is rate-limited per licence | `node --test worker` | **PR**, local |
| **D1 schema** | The migration creates every table and index, and enforces the unique `(method, tx_ref)` pair | `node --test worker/test/schema.test.mjs` | **PR**, local |
| **Order rules** | A honeypot, duplicate transaction, bad email, bad months, or sixth order in an hour is rejected | `node --test worker/test/public-api.test.mjs worker/test/domain.test.mjs` | **PR**, local |
| **STIX shape** | Deterministic IDs, one vulnerability per KEV entry, defanged indicator patterns, and no victim claims | `node --test worker/test/stix.test.mjs` | **PR**, local |
| **Timestamp rules** | Normalisation handles every upstream format and refuses unknown zones | `python3 scripts/normalize.py` | **PR**, local |
| **Python logic** | Collectors, status, orchestrator, and validator behave as specified | `python3 -m unittest discover -s scripts/tests -t scripts` | **PR**, local |
| **PR gate** | The three checks above are required by the ruleset | `bash scripts/setup-ruleset.sh` (verifies) | repo setting |
| **No bypass** | `bypass_actors` is empty; direct pushes are rejected | `gh api repos/nestho/threats-platform/rulesets` | repo setting |
| **Token hardening** | Default workflow token is read-only and cannot approve PRs | `gh api repos/nestho/threats-platform/actions/permissions/workflow` | repo setting |
| **Action pinning** | Every `uses:` is pinned to a full commit SHA | `grep -rn "uses:" .github/workflows/` | review |

A dimension with a number and no command is an aspiration, not a constraint.

---

## Measured, not yet enforced

| Metric | Today (2026-10-29) | Direction |
|---|---|---|
| Sources collected | **13** | add only with a real upstream |
| Published feeds | **14** (`+ status.json`, `validation.json`) | every feed has a UI surface |
| Python unit tests | **202** | must not fall |
| JavaScript unit tests | **250** | must not fall |
| Runtime dependencies | **0** | must stay 0 |
| Keyed upstreams | **1** (Cloudflare Radar) | every extra one needs a written reason |
| GitHub Actions pinned to a SHA | **9 of 9** | must stay 9 of 9 |
| Paths to `main` that bypass a check | **0** | must stay 0 |
| Pages HTTPS enforced | **yes** (`threats.top`) | must stay yes |
| Source files git treats as binary | **0** | must stay 0 |
| Secrets stored in git | **0** | must stay 0 |
| D1 tables | **8** | schema changes need a migration |
| Required human approvals | **0** | raise to 1 with a second maintainer |

---

## Deliberate non-constraints

These look like violations and are not. Do not "fix" them.

- **No framework, build step, or bundler.** Static HTML plus stdlib Python is why this costs nothing to run and has no frontend supply chain.
- **No `requirements.txt` entries.** Runtime dependencies are zero on purpose. Dev-only tools, if added, belong in `requirements-dev.txt`.
- **`data/*.json` is committed.** It is the database and the audit trail. Do not gitignore it or "clean up" feed churn.
- **Zero required approvals.** GitHub forbids self-approval, and the repository has one maintainer plus a bot. The PR plus three checks is the gate; a fourth human gate would deadlock. This is a staffing constraint, not a security preference.
- **Wiz runs every 30 days.** Its publication rate is monthly. Running it hourly would imply freshness it does not have.
- **The API Worker is separate from the feed pipeline.** It owns orders and licences and never writes to git or to `data/`. A public-site outage does not take it down, and an API outage does not stop publication; that separation is deliberate, not an integration gap.
- **D1 is not in git and has no schema file in `data/`.** The migration in `worker/migrations/` is the schema; operational rows are never exported into the repository.
- **Manual approval is a feature.** There is no on-chain watcher or price oracle. A human verifies each transfer because the two wallets are the only payment rails and a wrong-network or fake-token transfer must be caught before a key is issued.
- **No client-side pagination beyond what exists.** Client-side paging over committed JSON is correct at this scale.
- **`data/validation.json` is not a feed and is not validated as one.** The gate excludes it deliberately: if it validated itself, a second run would compare a report against the report that produced it, and the first field it checked would be its own verdict.
- **No "rules passed" count on the status page.** The checks are functions, not a registered list. Any such figure would be a constant presented as a measurement, which is the one thing this product exists to not do.

---

## Exceptions

_None._

Format for new rows: `| ID | Rule | Path | Reason | Owner | Expires |` — 90-day expiry.

---

## Open decisions

1. **Second maintainer / human approval.** Set `required_approving_review_count` to 1 when someone else can review. The script documents the change.
2. ~~**JSON Schema files.**~~ **Resolved.** `data/schema/` is generated from the validator's own `CONTRACT` table, checked for drift by the `Feed data` job, and validated against the real corpus by `tests/test_build_schemas.py`. Two under-declarations it found on the first run are listed in `ARCHITECTURE.md` section 11. What remains open is coverage, not existence: numeric ranges and the defanging rule are still gate-only by design, and are disclosed per file in `data/schema/index.json` under `gateOnly` rather than silently dropped. They cannot live in the schema documents themselves -- ajv strict mode rejects keywords outside the declared vocabulary.
3. **Browser end-to-end and accessibility tests.** `node --test` covers `esc()`, the API handlers, the schema, and the scheduler, not a rendered page. A headless smoke test over every page, including checkout and the admin dialogs, would close the highest-value remaining gap. It also blocks a real gate for the homepage's frozen-state hierarchy: that ordering is currently verified by rendering in a browser and reading computed geometry, which is a manual check, not a constraint. The `ajv` case in section 11 shows what a missing validator-side check costs -- every schema passed our own tests and 14 of 15 failed in the real tool -- and the same step belongs here as a dev dependency.
4. **Python type checking and linting.** `mypy` and `ruff` are dev dependencies. The project has held runtime dependencies at zero; a separate `requirements-dev.txt` keeps that property.
5. **Automatic payment reconciliation.** A watcher for the two wallets could pre-fill a match and leave the approval click to a human. It needs a chain RPC, a confirmation policy, and a way to handle wrong-network and fake-token transfers; manual review stays until that is designed.
6. **Admin identity beyond one account.** A second role (read-only support) would need per-user credentials, a role column on the audit log, and a way to revoke one admin without rotating the shared password.

---

## Guarding the bar itself

At review time, watch the diff for five moves: a threshold was moved, a test got easier, a checker was silenced, work was left unfinished, or a new exception appeared. Tightening this file should be silent; loosening it should be loud.
