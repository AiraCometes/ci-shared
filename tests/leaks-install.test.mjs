// Checks leaks/install.sh, the one way the leak check is put on a machine and into CI:
// `sudo leaks/install.sh /usr/local/libexec/leaks-hook /etc/gitconfig` on each WSL distro, and
// `leaks/install.sh <dir>` in the shared CI. It downloads Betterleaks, so these tests need the network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const LEAKS = resolve(import.meta.dirname, "../leaks");
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const chars = (n) => Array.from(randomBytes(n), (b) => ALNUM[b % ALNUM.length]).join("");

function withDir(fn) {
  return () => {
    const dir = mkdtempSync(join(tmpdir(), "leaks-install-"));
    try {
      fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
}

const install = (script, ...args) => spawnSync("sh", [script, ...args], { encoding: "utf8" });

test(
  "install puts the hook, its rules and config, and the pinned Betterleaks into the folder",
  withDir((dir) => {
    const lib = join(dir, "lib");
    const result = install(join(LEAKS, "install.sh"), lib);
    assert.equal(result.status, 0, result.stderr);
    for (const name of ["leaks-hook", "betterleaks"]) {
      assert.ok(statSync(join(lib, name)).mode & 0o111, `${name} is executable`);
    }
    assert.equal(readFileSync(join(lib, "leaks.toml"), "utf8"), readFileSync(join(LEAKS, "leaks.toml"), "utf8"));
    const pinned = readFileSync(join(LEAKS, "install.sh"), "utf8").match(/BETTERLEAKS_VERSION="?([0-9.]+)/)[1];
    assert.match(execFileSync(join(lib, "betterleaks"), ["version"], { encoding: "utf8" }), new RegExp(pinned.replaceAll(".", "\\.")));
    // The hooks in the installed gitconfig call the installed script.
    assert.match(readFileSync(join(lib, "gitconfig"), "utf8"), new RegExp(`command = ${lib}/leaks-hook pre-commit`));
  }),
);

test(
  "install refuses a Betterleaks download whose sha256 does not match, and installs nothing",
  withDir((dir) => {
    const copy = join(dir, "leaks");
    cpSync(LEAKS, copy, { recursive: true });
    const script = join(copy, "install.sh");
    writeFileSync(script, readFileSync(script, "utf8").replace(/BETTERLEAKS_SHA256="?[0-9a-f]{64}"?/, `BETTERLEAKS_SHA256="${"0".repeat(64)}"`));
    const lib = join(dir, "lib");
    const result = install(script, lib);
    assert.notEqual(result.status, 0);
    assert.ok(!existsSync(join(lib, "betterleaks")));
    assert.ok(!existsSync(join(lib, "leaks-hook")));
  }),
);

test(
  "install adds the hooks to the given system gitconfig once, and they stop a secret",
  withDir((dir) => {
    const lib = join(dir, "lib");
    const system = join(dir, "gitconfig");
    writeFileSync(system, "[core]\n\tautocrlf = input\n");
    for (let i = 0; i < 2; i++) {
      const result = install(join(LEAKS, "install.sh"), lib, system);
      assert.equal(result.status, 0, result.stderr);
    }
    const config = readFileSync(system, "utf8");
    assert.match(config, /autocrlf = input/, "the rest of the system gitconfig is kept");
    assert.equal(config.split(`path = ${lib}/gitconfig`).length - 1, 1, "the include is added once");

    const env = {
      ...process.env,
      GIT_CONFIG_SYSTEM: system,
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_AUTHOR_NAME: "t",
      GIT_AUTHOR_EMAIL: "t@example.com",
      GIT_COMMITTER_NAME: "t",
      GIT_COMMITTER_EMAIL: "t@example.com",
    };
    const work = join(dir, "work");
    execFileSync("git", ["init", "-q", work], { env });
    writeFileSync(join(work, "settings.txt"), `GH_TOKEN=github_pat_${chars(22)}_${chars(59)}\n`);
    execFileSync("git", ["add", "settings.txt"], { cwd: work, env });
    const commit = spawnSync("git", ["commit", "-qm", "settings"], { cwd: work, env, encoding: "utf8" });
    assert.notEqual(commit.status, 0, "the installed hook stops the commit");
    assert.match(commit.stderr, /github-fine-grained-pat/);
  }),
);
