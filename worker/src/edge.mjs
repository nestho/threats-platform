/**
 * Observation of unsolicited requests at our own API edge.
 *
 * `threats.top` is served by GitHub Pages, so the project sees nothing about
 * traffic to the public site -- `dig` returns GitHub's addresses and the
 * response says `server: GitHub.com`. `api.threats.top` is different: it is a
 * Cloudflare-proxied hostname running this Worker, and every request that
 * matches no route already costs one invocation before the response is
 * discarded. An HTTP request cannot be source-IP-spoofed the way a network-
 * layer packet can, because the three-way handshake has to complete, so those
 * discarded requests are the one genuinely live, self-owned observation this
 * project can make without renting a server.
 *
 * The privacy shape is copied deliberately from the Cowrie sensor contract in
 * docs/LIVE-SENSOR.md: minute, country, and a coarse class of what was asked
 * for. Never the raw path. Three reasons, all of them load-bearing:
 *
 *   * A path can carry a probe payload, and a token or identifier inside one
 *     would turn a telemetry table into a record of credentials.
 *   * Publishing the exact strings attackers request is an index of unpatched
 *     targets, which is a service to them and not to readers.
 *   * A fixed class set is what makes the series comparable over time. Free
 *     text would make every week's chart unrelatable to the last.
 *
 * This is shadow telemetry: it writes, and nothing reads it yet. The volume of
 * scanning that reaches one obscure API hostname is unknown, and a "live
 * attack map" built on a handful of hits a day would be the kind of overclaim
 * the rest of this repository is structured to avoid. The reading side is a
 * separate decision that should be made with numbers in front of it.
 */

export const PATH_CLASSES = Object.freeze([
  "root",
  "env-file",
  "vcs-path",
  "credential-file",
  "admin-panel",
  "framework-probe",
  "scanner-generic",
  "other",
]);

// Ordered, first match wins, and the order is the point: `/.ssh/id_rsa` is a
// credential path, not a generic scanner hit, and `/wp-config.php` is a
// credential file rather than a WordPress admin probe.
//
// `(?![\w-])` is the boundary rather than `(\/|$)`, because real probes carry
// extensions and query strings: `/wp-login.php` must classify as an admin panel
// even though the token is followed by a dot, while `/administratorx` must not
// classify as one at all.
const TOKEN_END = String.raw`(?![\w-])`;
const CLASS_PATTERNS = [
  [/^\/$/, "root"],
  [`^\\/\\.env${TOKEN_END}`, "env-file"],
  [`^\\/(\\.git|\\.gitlab|\\.svn|\\.hg|\\.bzr)${TOKEN_END}`, "vcs-path"],
  [`^\\/(\\.aws|\\.ssh|\\.kube|\\.bashrc|\\.gitconfig|\\.htaccess)${TOKEN_END}`, "credential-file"],
  [`^\\/(id_rsa|shadow|passwd|web\\.config|wp-config\\.php)${TOKEN_END}`, "credential-file"],
  [`^\\/(wp-(login|admin|content|includes)|administrator|phpmyadmin|admin|manager|cgi-bin|owa)${TOKEN_END}`, "admin-panel"],
  [`^\\/(actuator|api\\/jsonws|solr|_next|debug|webui|vendor|phpinfo)${TOKEN_END}`, "framework-probe"],
  [/\.(php|asp|aspx|jsp|cgi|bak|old|sql|tar\.gz|zip)(\/|$|\?)/i, "scanner-generic"],
].map(([source, name]) => [new RegExp(source, "i"), name]);

const ISO_COUNTRY = /^[A-Z]{2}$/;

/**
 * Map a request path onto one fixed class.
 *
 * Returns a member of PATH_CLASSES for any string, including empty and
 * non-string input, so a caller can never write a dimension it did not choose.
 */
export function classifyPath(path) {
  if (typeof path !== "string" || path === "") return "other";
  for (const [pattern, name] of CLASS_PATTERNS) {
    if (pattern.test(path)) return name;
  }
  return "other";
}

/**
 * Whether observation is on. `off` is the default and the safe answer when the
 * variable is missing, misspelled, or the deploy predates the config.
 */
export function observationMode(env) {
  const mode = String(env?.EDGE_TELEMETRY ?? "off").trim().toLowerCase();
  return mode === "shadow" || mode === "public" ? mode : "off";
}

/**
 * Record one unmatched request. Returns the data point it wrote, or null when
 * nothing was written, so the caller and the tests can both see the decision.
 *
 * Never throws. This sits on the path that produces a 404: a telemetry binding
 * that is missing, misconfigured, or rate-limited must not turn a harmless
 * "no such endpoint" into a 500, and an observation that breaks the thing it
 * observes is worse than no observation.
 */
export function observeUnmatched({ request, env, path, now = () => Date.now() }) {
  if (observationMode(env) === "off") return null;
  const binding = env?.EDGE;
  if (!binding || typeof binding.writeDataPoint !== "function") return null;

  const claimed = String(request?.headers?.get?.("cf-ipcountry") ?? "").toUpperCase();
  const point = {
    blobs: [
      ISO_COUNTRY.test(claimed) ? claimed : "ZZ",
      classifyPath(path),
      String(request?.method ?? "GET").toUpperCase().slice(0, 8),
    ],
    doubles: [1],
    indexes: [String(Math.floor(now() / 60_000))],
  };
  try {
    binding.writeDataPoint(point);
  } catch {
    return null;
  }
  return point;
}
