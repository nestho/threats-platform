/**
 * Tests for assets/app.js
 *
 *     node --test assets/app.test.mjs
 *
 * esc() is the only thing standing between third-party text and innerHTML on
 * this site, and it had three divergent copies with no tests. These assert the
 * property that actually matters -- that no input can break out of either a text
 * node or a quoted attribute -- rather than testing the implementation.
 */
import assert from "node:assert/strict";
import test from "node:test";

import {
  esc,
  timeAgo,
  timeKey,
  recomputeHealth,
  collectionState,
  frozenNotice,
  formatDuration,
  validationSummary,
  validationLine,
  healthVerdict,
  setResultCount,
  getSavedTheme,
  getResolvedTheme,
  setTheme,
  toggleTheme,
  animateCounter,
} from "./app.js";

/*
 * These assert on the string esc() returns, not on a parsed DOM.
 *
 * An earlier draft used a fake document.createElement to check that hostile
 * input produced no child elements, which needs a real HTML parser -- jsdom, and
 * a node_modules directory in a project whose defining constraint is zero
 * dependencies. Asserting on the string is not a compromise here: esc() returns
 * a string, and the security property is a property of that string. If it
 * contains no raw < > " ', then no HTML parser -- however forgiving or buggy --
 * can be tricked into producing an element or breaking out of an attribute.
 *
 * The one thing a string check cannot prove is that a future renderer stops
 * passing unescaped data to innerHTML. That is a lint rule, not a unit test.
 */

/** The characters that must never survive esc() as themselves. */
const RAW_METACHARACTERS = /[<>"']/;

function assertNoRawMetacharacters(value) {
  const out = esc(value);
  assert.ok(
    !RAW_METACHARACTERS.test(out),
    `esc() leaked a raw metacharacter for ${JSON.stringify(value)} -> ${JSON.stringify(out)}`,
  );
  return out;
}

test("esc: round-trips ordinary text unchanged", () => {
  for (const value of ["hello", "CVE-2026-1234", "a b & c", "100%", ""]) {
    assert.equal(esc(value), value.replace(/&/g, "&amp;"), `failed for ${JSON.stringify(value)}`);
  }
});

test("esc: neutralises every character that can start a tag", () => {
  const out = esc('<script>alert(1)</script>');
  assert.ok(!out.includes("<"), "must not emit a raw <");
  assert.ok(out.includes("&lt;script&gt;"));
});

test("esc: neutralises an attribute breakout", () => {
  // The bug this exists to prevent: the old esc() escaped < > & but not quotes,
  // so it was unsafe in `attr="${value}"` and programs.html had to hand-roll a
  // second, weaker escape as a workaround.
  const payload = '" onmouseover="alert(1)" x="';
  const out = assertNoRawMetacharacters(payload);
  assert.ok(out.includes("&quot;"), "double quote must become an entity");
});

test("esc: neutralises a single-quote breakout", () => {
  const payload = "' onfocus='alert(1)";
  const out = assertNoRawMetacharacters(payload);
  assert.ok(out.includes("&#39;"), "single quote must become an entity");
});

test("esc: neutralises every known injection payload", () => {
  for (const payload of [
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "javascript:alert(1)",
    "<iframe src=//evil.tld>",
    "&lt;script&gt;",
    "<scr<script>ipt>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "javascript:alert(1)//",
    "<style>@import 'evil'</style>",
  ]) {
    assertNoRawMetacharacters(payload);
  }
});

test("esc: ampersands are always emitted as entities, never bare", () => {
  // A bare & followed by something entity-shaped would be re-decoded by the
  // parser, so every & esc() emits must be one it emitted itself.
  const out = esc('&lt;script&gt; & "x" <b>');
  assert.equal(out, "&amp;lt;script&amp;gt; &amp; &quot;x&quot; &lt;b&gt;");
  // Every & is followed by a known entity name and a semicolon.
  for (const match of out.matchAll(/&([^;]*);?/g)) {
    assert.ok(
      ["amp", "lt", "gt", "quot", "#39"].includes(match[1]),
      `unexpected entity ${JSON.stringify(match[0])}`,
    );
  }
});

test("esc: is injective, so two different values never render identically", () => {
  // An earlier draft asserted idempotency (esc(esc(x)) === esc(x)). That is
  // false and asserting it would have been asserting a bug: escaping "&lt;b&gt;"
  // again gives "&amp;lt;b&amp;gt;", because the & is itself escaped. A page
  // that double-escapes shows the user literal entities -- a cosmetic defect,
  // not a security one.
  //
  // The property that actually matters is injectivity: a malicious value and an
  // innocent one must never collapse to the same output, or escaping would lose
  // data and two different feed records could render indistinguishably.
  const samples = [
    "a", "b", "<b>", "&lt;b&gt;", "a&b", "a&amp;b", '"q"', "&quot;q&quot;",
    "<script>", "&lt;script&gt;", "CVE-2026-1", "CVE-2026-2", "", "&", "&amp;",
  ];
  const seen = new Map();
  for (const value of samples) {
    const out = esc(value);
    assert.ok(!seen.has(out), `collision: ${JSON.stringify(value)} and ${JSON.stringify(seen.get(out))} both -> ${JSON.stringify(out)}`);
    seen.set(out, value);
  }
  assert.equal(seen.size, samples.length);
});

test("esc: handles null and undefined without throwing", () => {
  assert.equal(esc(null), "");
  assert.equal(esc(undefined), "");
  assert.equal(esc(0), "0", "0 must not become empty");
  assert.equal(esc(false), "false");
});

test("esc: non-strings are coerced rather than producing [object Object] silently lost", () => {
  assert.equal(esc(42), "42");
  assert.equal(esc(["a", "b"]), "a,b");
});

test("timeAgo: renders recent times and degrades safely", () => {
  const now = Date.now();
  assert.equal(timeAgo(new Date(now - 5_000).toISOString()), "just now");
  assert.equal(timeAgo(new Date(now - 5 * 60_000).toISOString()), "5m ago");
  assert.equal(timeAgo(new Date(now - 3 * 3_600_000).toISOString()), "3h ago");
  assert.equal(timeAgo(new Date(now - 2 * 86_400_000).toISOString()), "2d ago");
});

test("timeAgo: returns an em dash for absent or unparseable input", () => {
  // This is the CERT-EU CEST bug: an RFC-2822 string with a European zone
  // abbreviation parses as Invalid Date in a JS engine, and used to leak through
  // as a broken timestamp instead of degrading.
  assert.equal(timeAgo(null), "—");
  assert.equal(timeAgo(""), "—");
  assert.equal(timeAgo("Tue, 22 Sep 2026 18:52:36 CEST"), "—");
  assert.equal(timeAgo("not a date"), "—");
});

/*
 * recomputeHealth exists because status.json is a snapshot: its `stale` flags
 * are frozen at generation time. The bug it prevents is the site showing
 * "all sources current" against five-hour-old timestamps after GitHub's
 * scheduler silently skipped several hourly slots.
 */
const NOW = new Date("2026-10-28T06:00:00Z").getTime();
const source = (overrides) => ({
  id: "cve",
  label: "CVE",
  cadence_minutes: 60,
  last_success: "2026-10-28T05:30:00Z",
  stale: false,
  critical: false,
  items: 10,
  ...overrides,
});

test("recomputeHealth: keeps a fresh source current", () => {
  const health = recomputeHealth({ sources: [source({})] }, NOW);
  assert.equal(health.sources[0].stale, false);
  assert.equal(health.sources[0].age_minutes, 30, "age is derived from last_success");
  assert.equal(health.overall, "ok");
});

test("recomputeHealth: ignores a stale flag that has outlived the snapshot", () => {
  // The published file says stale=false, but the timestamp is five hours old.
  const health = recomputeHealth(
    { overall: "ok", sources: [source({ last_success: "2026-10-28T01:00:00Z" })] },
    NOW,
  );
  assert.equal(health.sources[0].stale, true);
  assert.equal(health.overall, "degraded");
});

test("recomputeHealth: keeps a source stale when the file says so", () => {
  const health = recomputeHealth({ sources: [source({ stale: true })] }, NOW);
  assert.equal(health.sources[0].stale, true, "a published stale flag is never cleared client-side");
  assert.equal(health.overall, "degraded");
});

test("recomputeHealth: treats a missing or unparseable last_success as stale", () => {
  for (const last_success of [null, undefined, "", "not a date"]) {
    const health = recomputeHealth({ sources: [source({ last_success })] }, NOW);
    assert.equal(health.sources[0].stale, true, `failed for ${JSON.stringify(last_success)}`);
    assert.equal(health.sources[0].age_minutes, null);
  }
});

test("recomputeHealth: a stale critical source is an outage", () => {
  const health = recomputeHealth(
    { sources: [source({ critical: true, last_success: "2026-10-28T00:00:00Z" })] },
    NOW,
  );
  assert.equal(health.overall, "outage");
});

test("recomputeHealth: an error alone degrades, but does not reach outage", () => {
  const health = recomputeHealth({ sources: [source({ error: "HTTP 503" })] }, NOW);
  assert.equal(health.overall, "degraded");
  assert.equal(health.sources[0].stale, false);
});

test("recomputeHealth: a future timestamp from clock skew is not stale", () => {
  const health = recomputeHealth({ sources: [source({ last_success: "2026-10-28T07:00:00Z" })] }, NOW);
  assert.equal(health.sources[0].stale, false);
  assert.equal(health.sources[0].age_minutes, 0, "negative age must clamp to zero");
});

test("recomputeHealth: missing cadence falls back to a day, matching status.py", () => {
  // Fallback cadence is 1440 minutes, so staleness starts past 48 hours.
  const inside = recomputeHealth(
    { sources: [source({ cadence_minutes: undefined, last_success: "2026-10-27T07:00:00Z" })] },
    NOW,
  );
  assert.equal(inside.sources[0].stale, false, "23h is inside the 48h fallback window");
  const outside = recomputeHealth(
    { sources: [source({ cadence_minutes: undefined, last_success: "2026-10-26T05:00:00Z" })] },
    NOW,
  );
  assert.equal(outside.sources[0].stale, true, "49h is past the 48h fallback window");
});

/*
 * collectionState answers a different question from recomputeHealth. Not "is
 * this source late", but "is anything still writing this file at all". The
 * threshold must not fire on a working pipeline, and a working pipeline
 * legitimately leaves status.json alone: scripts/run_collectors.py returns
 * early when no source is due and the publish step commits only when data/
 * changed. So generated_at ages on its own, and the smallest limit that cannot
 * produce a false alarm is twice the shortest published cadence -- the same
 * rule status.py applies to a source, not a guessed constant.
 */
const statusFile = (generated_at, sources = [source({})]) => ({ generated_at, sources });

test("collectionState: a recently generated file is not frozen", () => {
  const state = collectionState(statusFile("2026-10-28T05:50:00Z"), NOW);
  assert.equal(state.known, true);
  assert.equal(state.frozen, false);
  assert.equal(state.ageMinutes, 10);
  assert.equal(state.limitMinutes, 120, "twice the shortest cadence");
});

test("collectionState: nothing being due is not a stalled pipeline", () => {
  // 90 minutes without a rewrite is normal: the hourly sources were not due yet.
  const state = collectionState(statusFile("2026-10-28T04:30:00Z"), NOW);
  assert.equal(state.frozen, false, "a working pipeline must never be reported as stopped");
});

test("collectionState: past twice the shortest cadence the pipeline is frozen", () => {
  const state = collectionState(statusFile("2026-10-28T03:49:00Z"), NOW);
  assert.equal(state.ageMinutes, 131);
  assert.equal(state.frozen, true);
});

test("collectionState: the shortest cadence sets the limit, not the longest", () => {
  // wiz runs monthly. If the limit came from it, a stalled pipeline would look
  // healthy for 60 days, which is exactly the failure this function exists to see.
  const state = collectionState(
    statusFile("2026-10-20T06:00:00Z", [source({ id: "phishing" }), source({ id: "wiz", cadence_minutes: 43200 })]),
    NOW,
  );
  assert.equal(state.limitMinutes, 120);
  assert.equal(state.frozen, true);
});

test("collectionState: an absent or unparseable generated_at is unknown, not frozen", () => {
  for (const generated_at of [undefined, null, "", "not a date"]) {
    const state = collectionState(statusFile(generated_at), NOW);
    assert.equal(state.known, false, `failed for ${JSON.stringify(generated_at)}`);
    assert.equal(state.frozen, false, "the absence of a clock is not evidence of a stall");
    assert.equal(state.ageMinutes, null);
  }
});

test("collectionState: no registered sources means no derivable limit", () => {
  const state = collectionState(statusFile("2026-10-26T06:00:00Z", []), NOW);
  assert.equal(state.known, true);
  assert.equal(state.frozen, false, "without a cadence table the age proves nothing");
  assert.equal(state.limitMinutes, null);
});

test("collectionState: a future generated_at from clock skew clamps to zero", () => {
  const state = collectionState(statusFile("2026-10-28T07:00:00Z"), NOW);
  assert.equal(state.ageMinutes, 0);
  assert.equal(state.frozen, false);
});

test("collectionState: a zero or non-numeric cadence cannot collapse the limit", () => {
  const state = collectionState(
    statusFile("2026-10-28T03:00:00Z", [source({}), source({ cadence_minutes: 0 }), source({ cadence_minutes: "x" })]),
    NOW,
  );
  assert.equal(state.limitMinutes, 120, "a cadence of 0 would make every file look frozen");
  assert.equal(state.frozen, true);
});

/*
 * frozenNotice is the single wording shared by the status page banner, the
 * homepage health panel, and the console rail. This project has no browser
 * end-to-end suite, so asserting on the returned text is how the claim a
 * reader sees is pinned.
 */
const noticeFor = (generated_at, sources) =>
  frozenNotice(collectionState(statusFile(generated_at, sources), NOW));

test("frozenNotice: nothing to say while collection looks alive", () => {
  assert.equal(noticeFor("2026-10-28T05:50:00Z"), null);
  assert.equal(noticeFor("2026-10-28T04:30:00Z"), null, "nothing due is not a stall");
  assert.equal(frozenNotice(null), null);
});

test("frozenNotice: states the age, the limit, and the fact that it is frozen", () => {
  const notice = noticeFor("2026-10-28T03:49:00Z");
  assert.equal(notice.headline, "Collection is not running");
  assert.equal(notice.short, "collection stopped 2h ago");
  assert.match(notice.detail, /generated 2h ago and has not been rewritten since/);
  assert.match(notice.detail, /rewrites it at least every 2h/);
  assert.match(notice.detail, /nothing here changes on its own/);
});

test("frozenNotice: blames the pipeline, never an upstream feed", () => {
  // "Critical source is stale" pointed at NVD while NVD was healthy and it was
  // the scheduler that had stopped. The two faults need two sentences.
  const notice = noticeFor("2026-10-28T03:49:00Z");
  const all = `${notice.headline} ${notice.short} ${notice.detail}`;
  assert.doesNotMatch(all, /source is stale|NVD|upstream is down/i);
});

test("frozenNotice: the shortest cadence sets the stated limit", () => {
  const notice = noticeFor("2026-10-26T06:00:00Z", [
    source({ cadence_minutes: 60 }),
    source({ cadence_minutes: 120 }),
  ]);
  assert.equal(notice.short, "collection stopped 2d ago");
  assert.match(notice.detail, /at least every 2h/);
});

/*
 * healthVerdict is the one precedence rule shared by the console rail on every
 * page and the homepage health panel. Two copies of it is how one page ends up
 * calling a broken publication gate a stale source.
 */
const healthyStatus = {
  generated_at: "2026-10-28T05:55:00Z",
  sources: [source({ last_success: "2026-10-28T05:50:00Z" })],
};
const gateReport = (overrides) => ({
  overall: "valid", errors: [], warnings: [], generated_at: "2026-10-28T05:56:00Z",
  feeds: { "iocs.json": { records: 3 } }, ...overrides,
});

test("healthVerdict: healthy data and a passing gate is the boring answer", () => {
  const verdict = healthVerdict(healthyStatus, verdictReport(), NOW);
  assert.equal(verdict.state, "ok");
  assert.equal(verdict.label, "all sources current");
  assert.equal(verdict.headline, "All 1 sources current");
  assert.equal(verdict.notice, null);
});

test("healthVerdict: a failed gate outranks a stalled pipeline", () => {
  // Old-but-verified and unverified are different faults, and the more serious
  // one must not be explained away by the milder banner sitting next to it.
  const stalled = { ...healthyStatus, generated_at: "2026-10-28T01:00:00Z" };
  const verdict = healthVerdict(stalled, verdictReport({
    overall: "invalid", errors: ["data/cves.json: snapshot_id mismatch"],
  }), NOW);
  assert.equal(verdict.state, "outage");
  assert.match(verdict.label, /^gate failed \(1 error\)$/);
  assert.match(verdict.headline, /^Publication gate failed \(1 error\)$/);
});

test("healthVerdict: a stalled pipeline outranks the per-source verdict", () => {
  const verdict = healthVerdict(
    { ...healthyStatus, generated_at: "2026-10-28T01:00:00Z" }, verdictReport(), NOW);
  assert.equal(verdict.state, "outage");
  assert.equal(verdict.label, "collection stopped 5h ago");
  assert.equal(verdict.headline, "Collection is not running");
});

test("healthVerdict: a missing report is not a verdict and changes nothing", () => {
  for (const missing of [null, undefined]) {
    const verdict = healthVerdict(healthyStatus, missing, NOW);
    assert.equal(verdict.gateFailed, false, "absence must not read as a failure");
    assert.equal(verdict.state, "ok", "absence must not read as a failure either");
    assert.equal(verdict.label, "all sources current");
  }
});

test("healthVerdict: any non-valid overall is a failed gate", () => {
  for (const overall of ["invalid", "failed", "", undefined]) {
    assert.equal(healthVerdict(healthyStatus, verdictReport({ overall }), NOW).gateFailed, true,
                 `failed for ${JSON.stringify(overall)}`);
  }
});

test("healthVerdict: error count is grammatical at one and at many", () => {
  assert.equal(healthVerdict(healthyStatus, verdictReport({ overall: "invalid", errors: ["a"] }), NOW).label,
               "gate failed (1 error)");
  assert.match(
    healthVerdict(healthyStatus, verdictReport({ overall: "invalid", errors: ["a", "b"] }), NOW).label,
    /gate failed \(2 errors\)/);
});

test("healthVerdict: a stale critical source is an outage without a gate or stall", () => {
  const verdict = healthVerdict(
    { generated_at: "2026-10-28T05:55:00Z",
      sources: [source({ critical: true, last_success: "2026-10-26T01:00:00Z" })] },
    verdictReport(), NOW);
  assert.equal(verdict.state, "outage");
  assert.equal(verdict.headline, "Critical source is stale");
  assert.equal(verdict.label, "critical outage");
});

test("formatDuration: shortest honest unit, and a dash for absent or bad data", () => {
  assert.equal(formatDuration(52), "52m");
  assert.equal(formatDuration(60), "1h");
  assert.equal(formatDuration(1080), "18h");
  assert.equal(formatDuration(1440), "1d");
  assert.equal(formatDuration(2880), "2d");
  assert.equal(formatDuration(0), "0m", "a real zero stays zero");
  for (const bad of [null, undefined, "", NaN, -1, "x"]) {
    assert.equal(formatDuration(bad), "—", `failed for ${String(bad)}`);
  }
});

/*
 * data/validation.json is the publication gate's verdict, committed next to the
 * files it describes so a reader can check it rather than take the page's word.
 * These assert on the sentence a visitor actually sees.
 */
const verdictReport = (overrides) => ({
  schema_version: 1,
  generated_at: "2026-12-08T07:17:16Z",
  overall: "valid",
  feeds_checked: 13,
  errors: [],
  warnings: [],
  feeds: {
    "cves.json": { snapshot_id: "sha256:aa", records: 1718, updated_at: "2026-12-08T07:05:27Z" },
    "phishing.json": { snapshot_id: "sha256:bb", records: 300, updated_at: "2026-12-08T07:05:38Z" },
  },
  ...overrides,
});

test("validationSummary: counts only what the report contains", () => {
  const summary = validationSummary(verdictReport());
  assert.equal(summary.overall, "valid");
  assert.equal(summary.feeds, 2);
  assert.equal(summary.records, 2018, "records are summed across feeds");
  assert.equal(summary.errors, 0);
  assert.equal(summary.warnings, 0);
  assert.equal(summary.checked_at, "2026-12-08T07:17:16Z");
});

test("validationSummary: survives a missing or malformed report", () => {
  for (const bad of [null, undefined, "", "text", 42]) {
    assert.equal(validationSummary(bad), null, `failed for ${JSON.stringify(bad)}`);
  }
  const partial = validationSummary({ overall: "valid" });
  assert.equal(partial.feeds, 0);
  assert.equal(partial.records, 0);
  assert.equal(partial.checked_at, null);
});

test("validationSummary: a non-valid overall is never rounded up to valid", () => {
  for (const overall of ["invalid", "failed", undefined, "OK"]) {
    assert.equal(validationSummary(verdictReport({ overall })).overall, "invalid",
                 `failed for ${JSON.stringify(overall)}`);
  }
});

test("validationSummary: ignores non-numeric and negative record counts", () => {
  const summary = validationSummary(verdictReport({
    feeds: {
      "a.json": { records: "300" },
      "b.json": { records: -5 },
      "c.json": { records: 10 },
      "d.json": {},
    },
  }));
  assert.equal(summary.records, 10, "a string, a negative, and a missing count add nothing");
});

test("validationLine: states what passed, over how much data, when", () => {
  const line = validationLine(validationSummary(verdictReport()));
  assert.match(line, /^2 feeds and 2,018 records passed the publication gate/);
  assert.match(line, /at 2026-12-08 07:17 UTC/);
});

test("validationLine: says so out loud when the gate failed", () => {
  const line = validationLine(validationSummary(verdictReport({
    overall: "invalid",
    errors: ["data/cves.json: snapshot_id mismatch", "data/ghsa.json: empty"],
  })));
  assert.match(line, /^Gate FAILED: 2 error\(s\) across 2 feeds\./);
  assert.doesNotMatch(line, /passed/);
});

test("validationLine: renders nothing rather than claiming anything", () => {
  assert.equal(validationLine(null), null);
});

test("validationLine: mentions warnings without hiding them", () => {
  const line = validationLine(validationSummary(verdictReport({ warnings: ["w1", "w2", "w3"] })));
  assert.match(line, /with 3 warning\(s\)\.$/);
});

/*
 * status.json now publishes its own expiry. Trusting it keeps the page and a
 * consumer reading the JSON on one verdict; the cadence derivation stays as the
 * fallback for a file written before the field existed.
 */
test("collectionState: honours a published fresh_until", () => {
  const withDeadline = {
    generated_at: "2026-10-28T06:00:00Z",
    fresh_until: "2026-10-28T08:00:00Z",
    sources: [source({})],
  };
  const inside = collectionState(withDeadline, new Date("2026-10-28T07:30:00Z").getTime());
  assert.equal(inside.frozen, false);
  assert.equal(inside.limitMinutes, 120, "limit is read from the published deadline");

  const outside = collectionState(withDeadline, new Date("2026-10-28T08:01:00Z").getTime());
  assert.equal(outside.frozen, true);
  assert.equal(outside.limitMinutes, 120);
});

test("collectionState: falls back to the cadence table for an older status.json", () => {
  for (const fresh_until of [undefined, null, "", "not a date"]) {
    const state = collectionState(
      { generated_at: "2026-10-28T03:49:00Z", fresh_until, sources: [source({})] },
      NOW,
    );
    assert.equal(state.limitMinutes, 120, `failed for ${JSON.stringify(fresh_until)}`);
    assert.equal(state.frozen, true);
  }
});

test("collectionState: a published deadline equal to generation time is already expired", () => {
  const state = collectionState(
    { generated_at: "2026-10-28T05:50:00Z", fresh_until: "2026-10-28T05:50:00Z", sources: [source({})] },
    NOW,
  );
  assert.equal(state.frozen, true, "a deadline equal to generation time is genuinely expired");
  assert.equal(state.limitMinutes, 0);
});

test("recomputeHealth: preserves fields the renderer needs", () => {
  const health = recomputeHealth({ sources: [source({})], generated_at: "2026-10-28T05:59:00Z" }, NOW);
  assert.deepEqual(
    { id: health.sources[0].id, items: health.sources[0].items, generated_at: health.generated_at },
    { id: "cve", items: 10, generated_at: "2026-10-28T05:59:00Z" },
  );
});

test("timeKey: sorts unparseable timestamps last instead of corrupting order", () => {
  // A NaN comparator makes Array.sort's output engine-defined. timeKey must
  // never return NaN.
  const good1 = "2026-09-24T16:17:22Z";
  const good2 = "2026-09-20T00:00:00Z";
  const bad = "Tue, 22 Sep 2026 18:52:36 CEST";
  const events = [{ t: bad }, { t: good1 }, { t: null }, { t: good2 }];
  events.sort((a, b) => timeKey(b.t) - timeKey(a.t));
  assert.deepEqual(events.map((e) => e.t), [good1, good2, bad, null]);
  for (const value of [null, undefined, "", bad, "nonsense"]) {
    assert.ok(!Number.isNaN(timeKey(value)), `timeKey(${JSON.stringify(value)}) must not be NaN`);
  }
});

test("animateCounter skips motion when reduced motion is requested", () => {
  const previousWindow = globalThis.window;
  globalThis.window = { matchMedia: () => ({ matches: true }) };
  const element = { textContent: "—" };
  try {
    animateCounter(element, "1,250");
    assert.equal(element.textContent, "1,250");
  } finally {
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  }
});

/*
 * Guard: no literal control bytes in source.
 *
 * Added after worker/admin.js shipped with a control-character regex written as
 * /[<NUL>-<US><DEL>]/ -- real 0x00/0x1f/0x7f bytes in the file rather than
 * escape sequences. It behaved correctly, but it made git classify the file as
 * binary, so diffs and code review were useless, and the bytes are invisible in
 * every editor.
 *
 * The companion bug was worse: a test payload whose NUL was also literal, so the
 * test passed for a reason its name did not describe ("Acme Admin" with a space
 * in the name and a NUL in the string).
 *
 * A repo-wide lint does not belong in a test file on principle, but it runs in
 * the same `node --test assets worker` invocation as everything else, so the
 * check is actually executed rather than merely written down.
 */
test("theme: getSavedTheme defaults to system in headless environment", () => {
  assert.equal(getSavedTheme(), "system");
});

test("theme: getResolvedTheme resolves explicit and fallback themes", () => {
  assert.equal(getResolvedTheme("light"), "light");
  assert.equal(getResolvedTheme("dark"), "dark");
  assert.equal(getResolvedTheme("system"), "dark");
});

test("setResultCount: pluralises regular nouns and takes an irregular plural", () => {
  const element = { textContent: "" };

  setResultCount(element, 1, "result");
  assert.equal(element.textContent, "1 result");

  setResultCount(element, 3, "result");
  assert.equal(element.textContent, "3 results");

  setResultCount(element, 1, "country", "countries");
  assert.equal(element.textContent, "1 country");

  setResultCount(element, 23, "country", "countries");
  assert.equal(element.textContent, "23 countries");
});

test("repo: no source file contains a literal control byte", async () => {
  const { readdir, readFile } = await import("node:fs/promises");
  const { join, extname } = await import("node:path");

  const ROOT = new URL("../", import.meta.url).pathname;
  const TEXT_EXT = new Set([".js", ".mjs", ".css", ".py", ".html", ".yml", ".toml", ".md", ".json"]);
  const SKIP = new Set([".git", "node_modules", "__pycache__", "data"]);

  const offenders = [];
  async function walk(dir) {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (SKIP.has(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) { await walk(full); continue; }
      if (!TEXT_EXT.has(extname(entry.name))) continue;
      const raw = await readFile(full);
      for (let i = 0; i < raw.length; i += 1) {
        const b = raw[i];
        // Tab (9), LF (10) and CR (13) are legitimate whitespace. Everything else
        // below 32, plus DEL, is a byte someone meant to write as an escape.
        const illegal = b < 9 || (b > 10 && b < 13) || (b > 13 && b < 32) || b === 127;
        if (illegal) {
          const line = raw.subarray(0, i).toString("utf8").split("\n").length;
          offenders.push(`${full.replace(ROOT, "")}:${line} byte 0x${b.toString(16).padStart(2, "0")}`);
          break;
        }
      }
    }
  }
  await walk(ROOT);
  assert.deepEqual(offenders, [], `literal control bytes found:\n${offenders.join("\n")}`);
});
