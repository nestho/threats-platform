/*
 * Shared helpers for threats.top
 *
 * Every page had its own copy of esc(), showToast(), copyText() and timeAgo().
 * Three copies of an escaping function is three chances to ship an XSS, and the
 * copies had already drifted -- programs.html hand-rolled a second, weaker
 * escape for an attribute (see DOM attribute helpers below).
 */

/**
 * Escape a string for interpolation into HTML.
 *
 * Handles BOTH text and quoted-attribute context. The previous version used
 * `div.textContent = s; return div.innerHTML`, which escapes < > & but NOT quotes
 * -- correct in a text node, wrong inside `attr="${value}"`. That is why
 * programs.html had a separate `"`-only escape: the shared one could not be used
 * in an attribute. One correct escaper, used everywhere, removes the temptation.
 *
 * @param {unknown} value
 * @returns {string} safe to interpolate into HTML text or a quoted attribute
 */
export function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Compact relative time. Returns an em dash for absent or unparseable input. */
export function timeAgo(value) {
  if (!value) return '—';
  const t = new Date(value).getTime();
  if (Number.isNaN(t)) return '—';
  const seconds = (Date.now() - t) / 1000;
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

/**
 * Render a minute count as the shortest honest unit: `52m`, `3h`, `4d`.
 *
 * Shared because the cadence column, the frozen-collection banner, and the
 * console rail all describe the same quantity, and a per-page copy of the
 * rounding rule would let them disagree about how late the same source is.
 * An absent, negative, or unparseable count is a data fault rather than zero,
 * so it renders as the same em dash the rest of the site uses for
 * "unavailable" -- printing "0m" for missing data would claim freshness that
 * was never measured.
 */
export function formatDuration(minutes) {
  if (minutes === null || minutes === undefined || minutes === "") return '—';
  const value = Number(minutes);
  if (!Number.isFinite(value) || value < 0) return '—';
  if (value >= 1440) return `${Math.round(value / 1440)}d`;
  if (value >= 60) return `${Math.round(value / 60)}h`;
  return `${Math.round(value)}m`;
}

/**
 * Sort key for a mixed-format timestamp.
 *
 * The previous sort was `new Date(b.time || 0) - new Date(a.time || 0)`. When
 * any timestamp was unparseable that comparator returned NaN, and Array.sort with
 * a NaN comparator leaves ordering engine-defined rather than chronological.
 * The collectors now emit ISO-8601 UTC everywhere, but a null or malformed value
 * must not be able to corrupt ordering, so unparseable values sort last.
 */
export function timeKey(value) {
  if (!value) return -Infinity;
  const t = new Date(value).getTime();
  return Number.isNaN(t) ? -Infinity : t;
}

let toastTimer;

/** Show a transient message in the page's toast, announced to screen readers. */
export function showToast(message) {
  const toast = document.getElementById('toast');
  if (!toast) return;
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 1600);
}

/** Copy text, reporting the outcome in the toast rather than failing silently. */
export async function copyText(text, okMessage = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(okMessage);
    return true;
  } catch {
    showToast('Copy failed');
    return false;
  }
}

/**
 * Copy an absolute URL for a data endpoint.
 *
 * Uses location.origin so the same code works on a custom domain, on a preview
 * deployment, and on localhost, without hardcoding threats.top.
 */
export function copyEndpointUrl(path, okMessage = 'Copied endpoint') {
  return copyText(location.origin + path, okMessage);
}

/**
 * Fetch JSON, returning null on any failure rather than throwing.
 *
 * Every page used Promise.allSettled and then re-checked .status, which is fine
 * but easy to get subtly wrong. This keeps the call sites to one line while
 * preserving the "one dead feed must not blank the page" behaviour.
 */
export async function fetchJson(path) {
  try {
    const response = await fetch(path);
    if (!response.ok) return null;
    return await response.json();
  } catch {
    return null;
  }
}

/**
 * Fetch several JSON files at once, keyed by name.
 *
 * Never rejects and never throws: a feed that fails to load comes back as null so
 * the page can degrade to "unavailable" for that section only.
 */
export async function fetchAll(map) {
  const names = Object.keys(map);
  const values = await Promise.all(names.map((name) => fetchJson(map[name])));
  return Object.fromEntries(names.map((name, i) => [name, values[i]]));
}

/**
 * Recompute source freshness against the reader's clock.
 *
 * status.json records `stale` when it is generated, but the file is only
 * rewritten when a collector publishes. A missed schedule slot leaves the file
 * claiming "current" while its timestamps age, and the UI would trust a verdict
 * that quietly stopped being true. Cadence and last_success are enough to
 * re-derive it, using the same rules as scripts/status.py: stale past twice the
 * cadence, outage when a critical source is stale, degraded on any error.
 *
 * @param {{sources?: object[], overall?: string}} status
 * @param {number} now  epoch milliseconds, injectable for tests
 */
export function recomputeHealth(status, now = Date.now()) {
  const sources = (status.sources || []).map((source) => {
    const cadence = Number(source.cadence_minutes) || 1440;
    const last = source.last_success ? new Date(source.last_success).getTime() : NaN;
    const ageMinutes = Number.isNaN(last)
      ? Infinity
      : Math.floor(Math.max(0, now - last) / 60000);
    return {
      ...source,
      age_minutes: Number.isFinite(ageMinutes) ? ageMinutes : null,
      stale: Boolean(source.stale) || ageMinutes > cadence * 2,
    };
  });
  const critical = sources.some((source) => source.critical && source.stale);
  const degraded = sources.some((source) => source.stale || source.error);
  return { ...status, sources, overall: critical ? 'outage' : degraded ? 'degraded' : 'ok' };
}

/**
 * Decide whether collection has stopped, using the reader's clock.
 *
 * `recomputeHealth` re-derives every source from its own `last_success`, so a
 * missed schedule does surface as stale -- but that describes the symptom. When
 * nothing publishes at all, the more useful fact is that `status.json` itself
 * has not been rewritten: every verdict on the page, including the recomputed
 * one, is frozen at the instant the file was generated. Saying "critical source
 * is stale" points at an upstream that may be perfectly healthy, when the thing
 * that broke is the pipeline that asks it.
 *
 * The threshold is not a guessed constant, and getting it wrong produces false
 * alarms on a working site. `scripts/run_collectors.py` returns early when no
 * source is due and leaves `data/` untouched, and the publish step commits only
 * when `data/` changed -- so a healthy pipeline legitimately lets `generated_at`
 * age between runs. It must rewrite the file at least once per shortest
 * cadence, or some source was overdue and did not run. Twice the shortest
 * published cadence is therefore the smallest limit that cannot fire on a
 * working pipeline, and it is the same "twice its cadence" rule that
 * `scripts/status.py` applies to a source.
 *
 * @param {{generated_at?: string, sources?: object[]}} status
 * @param {number} now  epoch milliseconds, injectable for tests
 * @returns {{known: boolean, frozen: boolean, ageMinutes: number|null, limitMinutes: number|null}}
 */
export function collectionState(status, now = Date.now()) {
  const generated = status.generated_at ? new Date(status.generated_at).getTime() : NaN;
  if (Number.isNaN(generated)) {
    return { known: false, frozen: false, ageMinutes: null, limitMinutes: null };
  }
  const ageMinutes = Math.max(0, Math.floor((now - generated) / 60000));
  const cadences = (status.sources || [])
    .map((source) => Number(source.cadence_minutes))
    .filter((value) => Number.isFinite(value) && value > 0);
  // Prefer the deadline the pipeline published. It is derived from the same
  // table the UI would use, so trusting it costs nothing and means a consumer
  // reading the JSON and a reader looking at the page reach one verdict.
  if (status.fresh_until) {
    const deadline = new Date(status.fresh_until).getTime();
    if (!Number.isNaN(deadline)) {
      const limitMinutes = Math.max(0, Math.round((deadline - generated) / 60000));
      return { known: true, frozen: now > deadline, ageMinutes, limitMinutes };
    }
  }
  if (!cadences.length) {
    return { known: true, frozen: false, ageMinutes, limitMinutes: null };
  }
  const limitMinutes = Math.min(...cadences) * 2;
  return { known: true, frozen: ageMinutes > limitMinutes, ageMinutes, limitMinutes };
}

/**
 * The one wording for a stalled pipeline.
 *
 * Three surfaces report this -- the status page banner, the homepage health
 * panel, and the console rail on every console page -- and they would otherwise
 * each carry their own sentence and disagree about the same incident. Returning
 * the strings from one place also makes the claim testable: this project has no
 * browser end-to-end suite (CONSTRAINTS.md open decision 3), and asserting on
 * the returned text proves what a reader sees without needing one.
 *
 * Returns null whenever collection looks alive, so callers render nothing.
 *
 * @param {{frozen: boolean, ageMinutes: number|null, limitMinutes: number|null}} state
 */
export function frozenNotice(state) {
  if (!state || !state.frozen) return null;
  const age = formatDuration(state.ageMinutes);
  const limit = formatDuration(state.limitMinutes);
  return {
    headline: 'Collection is not running',
    short: `collection stopped ${age} ago`,
    detail: `status.json was generated ${age} ago and has not been rewritten since; `
      + `a healthy pipeline rewrites it at least every ${limit}. Every state on this page is `
      + `frozen at that moment, and nothing here changes on its own.`,
  };
}

/**
 * Summarise the published gate report (`data/validation.json`).
 *
 * The report is written by `validate_feeds.py --json` in the same commit as the
 * feeds it describes, so a reader can check the verdict against the files they
 * are looking at. Only counts the report actually contains are surfaced; there
 * is no "rules passed" figure here because the checks are functions rather than
 * a registered list, and inventing one would put a made-up number on a page
 * whose entire purpose is that it does not have made-up numbers.
 *
 * @param {{overall?: string, feeds?: object, errors?: string[], warnings?: string[], generated_at?: string}|null} report
 */
export function validationSummary(report) {
  if (!report || typeof report !== "object") return null;
  const feeds = report.feeds && typeof report.feeds === "object" ? report.feeds : {};
  const names = Object.keys(feeds);
  return {
    overall: report.overall === "valid" ? "valid" : "invalid",
    feeds: names.length,
    records: names.reduce((total, name) => {
      // Strictly a number. A count on a page that exists to be checkable is not
      // somewhere to be generous about types: "300" as a string, a negative, or
      // a missing field all mean the report did not say, and silence beats a
      // figure assembled by coercion.
      const value = feeds[name] && feeds[name].records;
      return typeof value === "number" && Number.isFinite(value) && value > 0 ? total + value : total;
    }, 0),
    errors: Array.isArray(report.errors) ? report.errors.length : 0,
    warnings: Array.isArray(report.warnings) ? report.warnings.length : 0,
    checked_at: report.generated_at || null,
  };
}

/**
 * One sentence describing what the gate proved, for a page footer or panel.
 * Returns null when there is no report, so callers can hide the element instead
 * of claiming anything.
 */
export function validationLine(summary) {
  if (!summary) return null;
  if (summary.overall !== "valid") {
    return `Gate FAILED: ${summary.errors} error(s) across ${summary.feeds} feeds.`;
  }
  return `${summary.feeds} feeds and ${summary.records.toLocaleString("en-US")} records `
    + `passed the publication gate`
    + (summary.checked_at ? ` at ${summary.checked_at.replace("T", " ").slice(0, 16)} UTC` : "")
    + (summary.warnings ? ` with ${summary.warnings} warning(s).` : ".");
}

/**
 * The single precedence rule for "what does the health indicator say".
 *
 * Both the console rail on every page and the homepage health panel needed
 * this ordering, and two copies of a precedence rule is how one page starts
 * calling a broken gate a stale source while the other calls it what it is.
 *
 *   1. A failed publication gate outranks everything. Unverified data is worse
 *      than old data, and a pipeline warning would explain away the graver
 *      fault.
 *   2. A stalled pipeline outranks the per-source verdict, because it is the
 *      reason those verdicts are frozen.
 *   3. Otherwise the recomputed source health.
 *
 * A missing gate report is not a verdict, so it changes nothing -- silence is
 * the honest output of an absent measurement, never a reassuring one.
 *
 * @param {object} file    the published status.json
 * @param {object|null} report  the published validation.json, or null
 * @param {number} now  epoch milliseconds, injectable for tests
 */
export function healthVerdict(file, report, now = Date.now()) {
  const status = recomputeHealth(file, now);
  const notice = frozenNotice(collectionState(file, now));
  const gateFailed = Boolean(report) && report.overall !== 'valid';
  const state = gateFailed || notice ? 'outage' : status.overall;
  const errorCount = Array.isArray(report?.errors) ? report.errors.length : 0;
  const headline = gateFailed
    ? `Publication gate failed (${errorCount} error${errorCount === 1 ? '' : 's'})`
    : notice
      ? notice.headline
      : status.overall === 'ok'
        ? `All ${status.sources.length} sources current`
        : status.overall === 'outage'
          ? 'Critical source is stale'
          : `${status.sources.filter((source) => source.stale || source.error).length} of `
            + `${status.sources.length} sources need attention`;
  const label = gateFailed
    ? `gate failed (${errorCount} error${errorCount === 1 ? '' : 's'})`
    : notice
      ? notice.short
      : status.overall === 'ok' ? 'all sources current' : status.overall === 'outage' ? 'critical outage' : 'degraded';
  return { status, notice, gateFailed, state, headline, label };
}

/**
 * Reveal a warning note when any of the given sources is stale or failing.
 *
 * Pages otherwise show only their own feed's `updated_at`, which cannot tell a
 * reader whether that timestamp is on schedule. status.json records cadence and
 * last_success, so consult it rather than duplicating cadence rules per page.
 *
 * @param {string} elementId  id of a hidden .note element
 * @param {string[]} sourceIds  status.json source ids used by this page
 */
export async function showStaleNote(elementId, sourceIds) {
  const element = document.getElementById(elementId);
  if (!element) return;
  const file = await fetchJson('/data/status.json');
  if (!file) return;
  const status = recomputeHealth(file);
  const affected = status.sources.filter(
    (source) => sourceIds.includes(source.id) && (source.stale || source.error),
  );
  if (!affected.length) return;
  element.hidden = false;
  element.className = 'note warn';
  element.innerHTML =
    'Stale or failing source' + (affected.length === 1 ? '' : 's') + ': '
    + affected.map((source) => esc(source.label)).join(', ')
    + '. The data below may be older than its cadence. '
    + '<a href="/status.html">See source status →</a>';
}

/**
 * Wire up a tab group with correct ARIA and keyboard behaviour.
 *
 * The previous markup was a row of <button>s with an .active class: no
 * role="tablist", no aria-selected, and arrow keys did nothing. This makes them
 * behave like the tabs they look like.
 *
 * @param {string} selector  container holding the tab buttons
 * @param {(id: string) => void} onChange
 */
export function initTabs(selector, onChange) {
  const root = document.querySelector(selector);
  if (!root) return;
  const tabs = [...root.querySelectorAll('[role="tab"]')];

  const select = (tab, focus = false) => {
    for (const other of tabs) {
      other.setAttribute('aria-selected', String(other === tab));
      other.tabIndex = other === tab ? 0 : -1;
    }
    onChange(tab.dataset.view);
    if (focus) tab.focus();
  };

  for (const tab of tabs) {
    tab.tabIndex = tab.getAttribute('aria-selected') === 'true' ? 0 : -1;
    tab.addEventListener('click', () => select(tab));
    tab.addEventListener('keydown', (event) => {
      const index = tabs.indexOf(tab);
      let next = null;
      if (event.key === 'ArrowRight') next = tabs[(index + 1) % tabs.length];
      else if (event.key === 'ArrowLeft') next = tabs[(index - 1 + tabs.length) % tabs.length];
      else if (event.key === 'Home') next = tabs[0];
      else if (event.key === 'End') next = tabs[tabs.length - 1];
      if (next) {
        event.preventDefault();
        select(next, true);
      }
    });
  }
}

/**
 * Update a result-count element and announce it.
 *
 * A count that changes silently on every keystroke is invisible to a screen
 * reader user; without this the search box appears to do nothing.
 *
 * `plural` exists for nouns that do not take a plain "s" ("country" is not
 * replaced by "countrys"), and defaults to the regular form.
 */
export function setResultCount(element, count, noun = 'result', plural = `${noun}s`) {
  if (!element) return;
  element.textContent = `${count} ${count === 1 ? noun : plural}`;
}

/**
 * Theme management for Threats.
 * Supports 'dark', 'light', or 'system', persisting to localStorage.
 */
export function getSavedTheme() {
  try {
    return (typeof localStorage !== 'undefined' && localStorage.getItem('threats-theme')) || 'system';
  } catch {
    return 'system';
  }
}

export function getResolvedTheme(preference = getSavedTheme()) {
  if (preference === 'light' || preference === 'dark') return preference;
  if (typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
    return 'light';
  }
  return 'dark';
}

export function updateThemeToggles(theme) {
  if (typeof document === 'undefined') return;
  const isDark = theme === 'dark';
  for (const btn of document.querySelectorAll('[data-theme-toggle]')) {
    btn.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
    btn.setAttribute('title', isDark ? 'Switch to light mode' : 'Switch to dark mode');
    btn.dataset.currentTheme = theme;
    const label = btn.querySelector('.theme-label');
    if (label && !label.classList.contains('visually-hidden')) {
      label.textContent = isDark ? 'Dark' : 'Light';
    }
  }
}

export function applyTheme(preference = getSavedTheme()) {
  const resolved = getResolvedTheme(preference);
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.setAttribute('data-theme', resolved);
    document.documentElement.style.colorScheme = resolved;
  }
  updateThemeToggles(resolved);
  return resolved;
}

export function setTheme(preference) {
  try {
    if (typeof localStorage !== 'undefined') {
      if (preference === 'system') {
        localStorage.removeItem('threats-theme');
      } else {
        localStorage.setItem('threats-theme', preference);
      }
    }
  } catch {
    // Ignore restricted localStorage
  }
  return applyTheme(preference);
}

export function toggleTheme() {
  const current = getResolvedTheme();
  const next = current === 'dark' ? 'light' : 'dark';
  return setTheme(next);
}

/**
 * Bring the console shell to life: current-page marking, UTC clock, and the
 * live source-health chip in the rail and top bar.
 *
 * Every page ships the shell as static HTML so it works without JavaScript;
 * this only upgrades it. Health is read from status.json, the same file the
 * status page uses, so the chip cannot drift from the source of truth.
 */
export function initConsoleShell() {
  applyTheme();

  if (typeof window !== 'undefined' && window.matchMedia) {
    try {
      window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
        if (getSavedTheme() === 'system') {
          applyTheme('system');
        }
      });
    } catch {
      // Older browsers
    }
  }

  // Ensure topbar theme toggle is present and wired
  if (typeof document !== 'undefined') {
    const topbarRight = document.querySelector('.topbar-right');
    if (topbarRight && !document.querySelector('.topbar-right [data-theme-toggle]')) {
      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.className = 'theme-toggle-btn';
      toggleBtn.setAttribute('data-theme-toggle', 'true');
      toggleBtn.innerHTML = `
        <span class="theme-icon sun" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
        </span>
        <span class="theme-icon moon" aria-hidden="true">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>
        </span>
        <span class="theme-label visually-hidden">Theme</span>
      `;
      topbarRight.prepend(toggleBtn);
    }

    const railFoot = document.querySelector('.rail-foot');
    if (railFoot && !document.querySelector('.rail-foot [data-theme-toggle]')) {
      const railToggle = document.createElement('button');
      railToggle.type = 'button';
      railToggle.className = 'rail-theme-btn';
      railToggle.setAttribute('data-theme-toggle', 'true');
      railToggle.innerHTML = `
        <span class="theme-icon sun" aria-hidden="true">☀️</span>
        <span class="theme-icon moon" aria-hidden="true">🌙</span>
        <span class="theme-label">Theme</span>
      `;
      railFoot.appendChild(railToggle);
    }

    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      btn.onclick = () => toggleTheme();
    });

    updateThemeToggles(getResolvedTheme());
  }
  const current = document.querySelector('.rail-nav a[aria-current="page"]');
  if (!current) {
    const here = location.pathname.replace(/index\.html$/, '/');
    for (const link of document.querySelectorAll('.rail-nav a')) {
      if (new URL(link.getAttribute('href'), location.origin).pathname === here) {
        link.setAttribute('aria-current', 'page');
        break;
      }
    }
  }

  const clock = document.getElementById('shell-clock');
  const stamp = () => {
    const now = new Date();
    if (clock) {
      clock.textContent = now.toISOString().slice(11, 16) + 'Z';
      clock.dateTime = now.toISOString();
    }
    for (const element of document.querySelectorAll('[data-shell-date]')) {
      element.textContent = now
        .toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC' })
        .toUpperCase();
    }
  };
  stamp();
  setInterval(stamp, 30000);

  const dot = document.getElementById('rail-dot');
  const label = document.getElementById('rail-health-text');
  const meta = document.getElementById('rail-health-meta');
  const chip = document.getElementById('live-chip');
  const chipText = document.getElementById('live-text');

  const paintHealth = (file, report) => {
    if (!file) {
      if (label) label.textContent = 'status unavailable';
      if (meta) meta.textContent = 'status.json unreachable';
      return;
    }
    const verdict = healthVerdict(file, report);
    const { status, notice, gateFailed, state, label: text } = verdict;
    // The rail must not show a generation clock that implies the file is still
    // being written, nor a source count that implies the data was verified.
    const checked = gateFailed
      ? 'snapshot not verified'
      : notice
        ? 'file not rewritten'
        : status.generated_at
          ? status.generated_at.slice(11, 16) + 'Z'
          : 'schedule unknown';
    if (dot) dot.className = `dot ${state}`;
    if (label) label.textContent = text;
    if (meta) meta.textContent = `${status.sources.length} sources · ${checked}`;
    if (chip) chip.className = `live-chip ${state}`;
    if (chipText) chipText.textContent = text;
  };

  // fetchJson resolves to null instead of rejecting, but an explicit second
  // handler keeps the chain complete if that ever changes. The gate report is
  // fetched alongside so one request failure cannot hide the other's verdict.
  Promise.all([
    fetchJson('/data/status.json'),
    fetchJson('/data/validation.json'),
  ]).then(([status, report]) => paintHealth(status, report),
         () => paintHealth(null, null));
  initInteractiveMotion();
}


/**
 * Apple-grade Interactive Motion & Micro-Interactions
 *
 * Provides dynamic cursor-tracking spotlight sheen, animated counter easing,
 * and tactile copy button feedback across cards and widgets.
 */

export function animateCounter(element, target, duration = 650) {
  if (!element) return;
  const num = typeof target === "number" ? target : parseInt(String(target).replace(/[^0-9]/g, ""), 10);
  if (isNaN(num) || num === 0) return;

  const start = 0;
  const startTime = performance.now();
  const hasComma = String(target).includes(",");
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
    element.textContent = hasComma ? num.toLocaleString("en-US") : String(target);
    return;
  }

  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    // Apple signature cubic deceleration
    const ease = 1 - Math.pow(1 - progress, 3);
    const current = Math.round(start + (num - start) * ease);
    element.textContent = hasComma ? current.toLocaleString("en-US") : String(current);
    if (progress < 1) {
      requestAnimationFrame(update);
    } else {
      element.textContent = hasComma ? num.toLocaleString("en-US") : String(target);
    }
  }
  requestAnimationFrame(update);
}

export function initSpotlightMotion() {
  if (typeof document === "undefined" || typeof window === "undefined") return;
  const isReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (isReduced) return;

  const selector = ".card, .stat-card, .feed-item, .tier-card, .pro-card, .step, .panel, .browse-card, .price-card";
  document.addEventListener("mousemove", (event) => {
    const target = event.target.closest(selector);
    if (!target) return;
    const rect = target.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    target.style.setProperty("--mouse-x", `${x}px`);
    target.style.setProperty("--mouse-y", `${y}px`);
  }, { passive: true });
}

export function enhanceCopyFeedback() {
  if (typeof document === "undefined") return;
  document.addEventListener("click", (event) => {
    const button = event.target.closest(".copy-inline, .copy-btn, #copy-json, #copy-hosts, #copy-md, [data-copy-button]");
    if (!button) return;
    const original = button.dataset.originalText || button.textContent;
    button.dataset.originalText = original;
    button.setAttribute("data-copied", "true");
    button.textContent = "✓ Copied";
    setTimeout(() => {
      button.removeAttribute("data-copied");
      button.textContent = original;
    }, 1500);
  }, { passive: true });
}

export function initInteractiveMotion() {
  initSpotlightMotion();
  enhanceCopyFeedback();

  if (typeof document !== "undefined") {
    // Animate stat numbers once on load
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          const el = entry.target;
          const text = el.textContent.trim();
          if (text && text !== "—" && !el.dataset.animated) {
            el.dataset.animated = "true";
            animateCounter(el, text);
          }
        }
      }
    }, { threshold: 0.1 });

    document.querySelectorAll(".stat-card .num, .stat .num, .num").forEach((numEl) => {
      observer.observe(numEl);
    });
  }
}
