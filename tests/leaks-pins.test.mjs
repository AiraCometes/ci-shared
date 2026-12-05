// leaks/install.sh downloads Betterleaks for machines and for the shared CI, while the tests here get
// it from mise.toml. Both must name the same version, so the tests check the Betterleaks that runs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const read = (path) => readFileSync(resolve(import.meta.dirname, "..", path), "utf8");

test("install.sh and mise.toml pin the same Betterleaks", () => {
  const ci = read("leaks/install.sh").match(/BETTERLEAKS_VERSION="?([0-9.]+)"?/)?.[1];
  const mise = read("mise.toml").match(/"aqua:betterleaks\/betterleaks"\s*=\s*"([0-9.]+)"/)?.[1];
  assert.ok(ci, "leaks/install.sh sets BETTERLEAKS_VERSION");
  assert.equal(ci, mise);
});

test("install.sh checks the download against a fixed sha256", () => {
  assert.match(read("leaks/install.sh"), /BETTERLEAKS_SHA256="?[0-9a-f]{64}"?/);
});
