// Run: cd extension && npm test     (no installs needed: Node has a test runner built in)

import assert from "node:assert/strict";
import { test } from "node:test";

import { check, shouldCheck } from "../lookup.js";

const FLAGGED = { flagged: true, matched: "paypal-login.com", score: 0.9, reasons: [] };

/** Stands in for chrome.storage.session. */
function fakeCache() {
  const data = {};
  return {
    get: async (key) => (key in data ? { [key]: data[key] } : {}),
    set: async (items) => void Object.assign(data, items),
  };
}

/** Stands in for fetch: records each request and gives the same answer every time. */
function fakeFetch(status, body) {
  const fn = async (url, options) => {
    fn.calls.push({ url, options });
    return { ok: status === 200, json: async () => body };
  };
  fn.calls = [];
  return fn;
}

test("only checks names that could be public sites", () => {
  assert.ok(shouldCheck("example.com"));
  for (const name of ["localhost", "printer", "192.168.1.1", "[::1]", ""]) {
    assert.ok(!shouldCheck(name), name);
  }
});

test("sends the hostname in the body, never in the address", async () => {
  const api = fakeFetch(200, FLAGGED);
  assert.deepEqual(await check("paypal-login.com", fakeCache(), api), FLAGGED);
  const { url, options } = api.calls[0];
  assert.ok(!url.includes("paypal"));
  assert.equal(options.method, "POST");
  assert.deepEqual(JSON.parse(options.body), { hostname: "paypal-login.com" });
});

test("remembers an answer for 10 minutes, then asks again", async () => {
  const api = fakeFetch(200, FLAGGED);
  const cache = fakeCache();
  let time = 0;
  const ask = () => check("paypal-login.com", cache, api, () => time);
  await ask();
  time = 9 * 60 * 1000;
  assert.deepEqual(await ask(), FLAGGED);
  assert.equal(api.calls.length, 1);
  time = 11 * 60 * 1000;
  await ask();
  assert.equal(api.calls.length, 2);
});

test("a failed check is null and is not remembered", async () => {
  const cache = fakeCache();
  const offline = async () => { throw new TypeError("Failed to fetch"); };
  assert.equal(await check("paypal-login.com", cache, offline), null);
  assert.equal(await check("paypal-login.com", cache, fakeFetch(503, {})), null);
  assert.deepEqual(await check("paypal-login.com", cache, fakeFetch(200, FLAGGED)), FLAGGED);
});