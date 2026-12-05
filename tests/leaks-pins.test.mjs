// The shared CI (leaks/action.yml) downloads Betterleaks itself, while the tests here get it from
// mise.toml. Both must name the same version, so the tests check the Betterleaks that CI runs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const read = (path) => readFileSync(resolve(import.meta.dirname, "..", path), "utf8");

test("the shared CI and mise.toml pin the same Betterleaks", () => {
  const ci = read("leaks/action.yml").match(/BETTERLEAKS_VERSION:\s*"?([0-9.]+)"?/)?.[1];
  const mise = read("mise.toml").match(/"aqua:betterleaks\/betterleaks"\s*=\s*"([0-9.]+)"/)?.[1];
  assert.ok(ci, "leaks/action.yml sets BETTERLEAKS_VERSION");
  assert.equal(ci, mise);
});

test("the shared CI checks the download against a fixed sha256", () => {
  assert.match(read("leaks/action.yml"), /BETTERLEAKS_SHA256:\s*"?[0-9a-f]{64}"?/);
});
