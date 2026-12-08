/**
 * Tests for the edge observation path.
 *
 * The properties worth pinning are the ones a future contributor is most likely
 * to break while trying to be helpful: putting the requested path into the
 * payload because "it would be more useful", or letting a telemetry failure
 * escape into the response. Both are asserted structurally, not by inspection.
 *
 *     node --test worker
 */
import assert from "node:assert/strict";
import test from "node:test";

import { PATH_CLASSES, classifyPath, observationMode, observeUnmatched } from "../src/edge.mjs";
import { createApp } from "../src/index.mjs";

function fakeBinding() {
  const points = [];
  return { points, writeDataPoint(point) { points.push(point); } };
}

function requestFor(path, { method = "GET", country = "DE" } = {}) {
  const headers = new Headers();
  if (country) headers.set("cf-ipcountry", country);
  return new Request(`https://api.threats.top${path}`, { method, headers });
}

test("classifyPath: recognises the scanning vocabulary it exists to sort", () => {
  const cases = [
    ["/", "root"],
    ["/.env", "env-file"],
    ["/.env.local", "env-file"],
    ["/.env.example", "env-file"],
    ["/.git/config", "vcs-path"],
    ["/.aws/credentials", "credential-file"],
    ["/id_rsa", "credential-file"],
    ["/wp-login.php", "admin-panel"],
    ["/phpmyadmin/index.php", "admin-panel"],
    ["/actuator/env", "framework-probe"],
    ["/api/jsonws/invoke", "framework-probe"],
    ["/shell.php", "scanner-generic"],
    ["/backup.sql", "scanner-generic"],
    ["/anything-else", "other"],
  ];
  for (const [path, expected] of cases) {
    assert.equal(classifyPath(path), expected, `misclassified ${path}`);
  }
});

test("classifyPath: order decides, and the more specific rule wins", () => {
  // Each of these would otherwise be claimed by a later, vaguer rule.
  assert.equal(classifyPath("/.git/config"), "vcs-path");
  assert.equal(classifyPath("/.gitlab/ci/tokens"), "vcs-path");
  assert.equal(classifyPath("/.ssh/id_rsa"), "credential-file", "not the generic scanner");
  assert.equal(classifyPath("/wp-config.php"), "credential-file", "not a WordPress admin probe");
  assert.equal(classifyPath("/phpmyadmin/index.php"), "admin-panel", "not the .php scanner rule");
});

test("classifyPath: a lookalike token is not the probe it resembles", () => {
  // The boundary is what separates a real probe from a legitimate path that
  // happens to start the same way. Without it `/administration` and
  // `/envoyer` would both be counted as attacks.
  assert.equal(classifyPath("/administratorx"), "other");
  assert.equal(classifyPath("/environment"), "other");
  assert.equal(classifyPath("/envoy/configuration"), "other");
  assert.equal(classifyPath("/git-history-notes"), "other");
  assert.equal(classifyPath("/admin"), "admin-panel", "the bare token still counts");
});

test("classifyPath: always returns a declared class, never the input", () => {
  const hostile = ["", null, undefined, 42, {}, "../../etc/passwd", "/%2e%2e/.env", "x".repeat(9000)];
  for (const value of hostile) {
    const name = classifyPath(value);
    assert.ok(PATH_CLASSES.includes(name), `${String(value).slice(0, 20)} -> ${name}`);
    assert.ok(!String(name).includes("/"), "a class must never contain a path");
  }
});

test("observationMode: off is the default, including for a missing or typo'd var", () => {
  assert.equal(observationMode({}), "off");
  assert.equal(observationMode(undefined), "off");
  assert.equal(observationMode({ EDGE_TELEMETRY: "" }), "off");
  assert.equal(observationMode({ EDGE_TELEMETRY: "SHADOW" }), "shadow", "mode is case-insensitive");
  assert.equal(observationMode({ EDGE_TELEMETRY: "public" }), "public");
  assert.equal(observationMode({ EDGE_TELEMETRY: "yes" }), "off", "an unknown mode is not enabled");
});

test("observeUnmatched: writes minute/country/class only", () => {
  const EDGE = fakeBinding();
  const point = observeUnmatched({
    request: requestFor("/.env", { country: "nl" }),
    env: { EDGE_TELEMETRY: "shadow", EDGE },
    path: "/.env",
    now: () => Date.UTC(2026, 11, 8, 7, 3, 40),
  });

  assert.deepEqual(point.blobs, ["NL", "env-file", "GET"], "country is upper-cased");
  assert.deepEqual(point.doubles, [1]);
  assert.equal(point.indexes.length, 1, "one index, the current minute bucket");
  assert.equal(Number(point.indexes[0]), Math.floor(Date.UTC(2026, 11, 8, 7, 3, 40) / 60_000));
});

test("observeUnmatched: an unknown or missing country is recorded as unknown", () => {
  for (const country of ["", "unknown", "NLD", "d3"]) {
    const EDGE = fakeBinding();
    const point = observeUnmatched({
      request: requestFor("/wp-login.php", { country }),
      env: { EDGE_TELEMETRY: "shadow", EDGE },
      path: "/wp-login.php",
    });
    assert.equal(point.blobs[0], "ZZ", `failed for ${JSON.stringify(country)}`);
  }
});

test("observeUnmatched: the requested path never reaches the payload", () => {
  const EDGE = fakeBinding();
  const secret = "/.aws/credentials?token=AKIA1234567890";
  const point = observeUnmatched({
    request: requestFor(secret),
    env: { EDGE_TELEMETRY: "public", EDGE },
    path: secret,
  });

  const serialised = JSON.stringify(point);
  assert.ok(!serialised.includes("AKIA1234567890"), "a probe payload must not be stored");
  assert.ok(!serialised.includes("credentials"), "the queried path is not a dimension");
  assert.equal(point.blobs[1], "credential-file");
});

test("observeUnmatched: nothing is written when disabled or when the binding is absent", () => {
  const EDGE = fakeBinding();
  assert.equal(observeUnmatched({ request: requestFor("/x"), env: { EDGE }, path: "/x" }), null);
  assert.equal(
    observeUnmatched({ request: requestFor("/x"), env: { EDGE_TELEMETRY: "shadow" }, path: "/x" }),
    null,
    "a deploy without the dataset binding must not fail",
  );
  assert.equal(EDGE.points.length, 0);
});

test("observeUnmatched: a binding that throws cannot break the response", () => {
  const EDGE = { writeDataPoint() { throw new Error("rate limited"); } };
  assert.equal(
    observeUnmatched({ request: requestFor("/x"), env: { EDGE_TELEMETRY: "shadow", EDGE }, path: "/x" }),
    null,
  );
});

test("router: an unmatched request is observed exactly once, a matched one never", async () => {
  const EDGE = fakeBinding();
  const env = { EDGE_TELEMETRY: "shadow", EDGE, ALLOWED_ORIGINS: "https://threats.top" };
  const app = createApp({ repo: {}, env });

  const probe = await app.handle(requestFor("/.git/config"));
  assert.equal(probe.status, 404, "the response a caller without telemetry would have got");
  assert.equal(EDGE.points.length, 1);
  assert.deepEqual(EDGE.points[0].blobs, ["DE", "vcs-path", "GET"]);

  const known = await app.handle(requestFor("/api/health"));
  assert.equal(known.status, 200);
  assert.equal(EDGE.points.length, 1, "a real endpoint is not scanning");

  const options = await app.handle(requestFor("/.env", { method: "OPTIONS" }));
  assert.equal(options.status, 204, "preflight is answered before any observation");
  assert.equal(EDGE.points.length, 1);
});

test("router: telemetry off changes nothing about the answer", async () => {
  const EDGE = fakeBinding();
  const app = createApp({ repo: {}, env: { EDGE_TELEMETRY: "off", EDGE } });
  const response = await app.handle(requestFor("/.env"));
  assert.equal(response.status, 404);
  assert.equal(EDGE.points.length, 0);
});
