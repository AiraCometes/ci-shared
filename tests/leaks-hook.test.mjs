// Checks the leak check in leaks/: the hooks in leaks/gitconfig, which /etc/gitconfig carries so that
// every repository on a machine runs them, and the leaks-hook script, with Betterleaks and leaks.toml
// beside it. The shared CI runs the same script over each repository's whole history.
// Each test builds a throwaway repository that reads the gitconfig as its system config, with the
// installed paths pointed at a temporary copy. Secrets are generated at run time.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const INSTALLED = "/usr/local/libexec/leaks-hook";
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

function chars(length) {
  return Array.from(randomBytes(length), (b) => ALNUM[b % ALNUM.length]).join("");
}

const token = () => `github_pat_${chars(22)}_${chars(59)}`;

// A repository whose system config is leaks/gitconfig, and a bare remote to push to.
function setup() {
  const dir = mkdtempSync(join(tmpdir(), "leaks-hook-"));
  const lib = join(dir, "lib");
  mkdirSync(lib);
  copyFileSync(join(ROOT, "leaks/leaks-hook"), join(lib, "leaks-hook"));
  chmodSync(join(lib, "leaks-hook"), 0o755);
  copyFileSync(join(ROOT, "leaks/leaks.toml"), join(lib, "leaks.toml"));
  const betterleaks = execFileSync("sh", ["-c", "command -v betterleaks"], { encoding: "utf8" }).trim();
  symlinkSync(betterleaks, join(lib, "betterleaks"));
  const system = join(dir, "gitconfig");
  writeFileSync(system, readFileSync(join(ROOT, "leaks/gitconfig"), "utf8").replaceAll(INSTALLED, lib));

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
  const git = (...args) => spawnSync("git", args, { cwd: work, env, encoding: "utf8" });
  execFileSync("git", ["init", "-q", "--bare", join(dir, "remote.git")], { env });
  execFileSync("git", ["init", "-q", "-b", "main", work], { env });
  assert.equal(git("remote", "add", "origin", join(dir, "remote.git")).status, 0);
  const write = (name, text) => writeFileSync(join(work, name), text);
  const commits = () => Number(git("rev-list", "--count", "--all").stdout.trim() || 0);
  const remoteRev = (ref) =>
    spawnSync("git", ["rev-parse", "--verify", "-q", ref], { cwd: join(dir, "remote.git"), env, encoding: "utf8" }).stdout.trim();
  const remoteHas = (ref) => remoteRev(ref) !== "";
  // A commit made with the leak hooks switched off, so the push is the only check left.
  const commitUnchecked = (message) =>
    git("-c", "hook.leaks-pre-commit.enabled=false", "-c", "hook.leaks-commit-msg.enabled=false", "commit", "-qm", message);
  write("README", "hello\n");
  git("add", "README");
  assert.equal(git("commit", "-qm", "first").status, 0, "a clean first commit goes through");
  return { dir, git, write, commits, remoteRev, remoteHas, commitUnchecked, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function withRepo(fn) {
  return () => {
    const repo = setup();
    try {
      fn(repo);
    } finally {
      repo.cleanup();
    }
  };
}

function assertStopped(result) {
  assert.notEqual(result.status, 0, `expected the leak check to stop it:\n${result.stdout}${result.stderr}`);
  assert.match(result.stderr, /github-fine-grained-pat/, "the finding names the rule");
  assert.doesNotMatch(result.stdout + result.stderr, /github_pat_[A-Za-z0-9]{10}/, "the finding is redacted");
}

test(
  "a clean commit and push go through",
  withRepo(({ git, write, remoteHas }) => {
    write("notes.txt", "nothing secret\n");
    git("add", "notes.txt");
    assert.equal(git("commit", "-qm", "notes").status, 0);
    assert.equal(git("push", "-q", "origin", "main").status, 0);
    assert.ok(remoteHas("refs/heads/main"));
  }),
);

test(
  "a staged secret stops the commit",
  withRepo(({ git, write, commits }) => {
    const before = commits();
    write("settings.txt", `GH_TOKEN=${token()}\n`);
    git("add", "settings.txt");
    assertStopped(git("commit", "-qm", "env"));
    assert.equal(commits(), before);
  }),
);

test(
  "a secret in the commit message stops the commit",
  withRepo(({ git, write, commits }) => {
    const before = commits();
    write("notes.txt", "nothing secret\n");
    git("add", "notes.txt");
    assertStopped(git("commit", "-qm", `use GH_TOKEN=${token()}`));
    assert.equal(commits(), before);
  }),
);

test(
  "the repository cannot allow a secret: gitleaks:allow, .gitleaksignore, its own config, or the environment",
  withRepo(({ dir, git, write, commits }) => {
    const before = commits();
    write(".gitleaks.toml", "[allowlist]\npaths = ['''.*''']\n");
    write(".betterleaks.toml", "[allowlist]\npaths = ['''.*''']\n");
    write(".gitleaksignore", "secret.txt:github-fine-grained-pat:1\n");
    write("secret.txt", `GH_TOKEN=${token()} # gitleaks:allow betterleaks:allow\n`);
    writeFileSync(join(dir, "allow-all.toml"), "[allowlist]\npaths = ['''.*''']\n");
    git("add", ".");
    const result = spawnSync("git", ["commit", "-qm", "allowed?"], {
      cwd: join(dir, "work"),
      env: {
        ...process.env,
        GIT_CONFIG_SYSTEM: join(dir, "gitconfig"),
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_AUTHOR_NAME: "t",
        GIT_AUTHOR_EMAIL: "t@example.com",
        GIT_COMMITTER_NAME: "t",
        GIT_COMMITTER_EMAIL: "t@example.com",
        BETTERLEAKS_CONFIG: join(dir, "allow-all.toml"),
        GITLEAKS_CONFIG: join(dir, "allow-all.toml"),
      },
      encoding: "utf8",
    });
    assertStopped(result);
    assert.equal(commits(), before);
  }),
);

test(
  "core.hooksPath does not switch the leak check off",
  withRepo(({ git, write, commits }) => {
    const before = commits();
    git("config", "core.hooksPath", "/nonexistent");
    write("settings.txt", `GH_TOKEN=${token()}\n`);
    git("add", "settings.txt");
    assertStopped(git("commit", "-qm", "env"));
    assert.equal(commits(), before);
  }),
);

test(
  "a pushed commit with a secret in its files stops the push",
  withRepo(({ git, write, remoteHas, commitUnchecked }) => {
    write("settings.txt", `GH_TOKEN=${token()}\n`);
    git("add", "settings.txt");
    assert.equal(commitUnchecked("env").status, 0);
    assertStopped(git("push", "-q", "origin", "main"));
    assert.ok(!remoteHas("refs/heads/main"));
  }),
);

test(
  "a pushed commit with a secret in its message stops the push",
  withRepo(({ git, write, remoteRev, commitUnchecked }) => {
    assert.equal(git("push", "-q", "origin", "main").status, 0);
    write("notes.txt", "nothing secret\n");
    git("add", "notes.txt");
    assert.equal(commitUnchecked(`use GH_TOKEN=${token()}`).status, 0);
    assertStopped(git("push", "-q", "origin", "main"));
    assert.equal(remoteRev("refs/heads/main"), git("rev-parse", "main~1").stdout.trim(), "the remote keeps only the clean commit");
  }),
);

test(
  "pushing a new branch of clean commits and deleting a branch go through",
  withRepo(({ git, remoteHas }) => {
    assert.equal(git("push", "-q", "origin", "main").status, 0);
    assert.equal(git("push", "-q", "origin", "main:refs/heads/topic").status, 0);
    assert.ok(remoteHas("refs/heads/topic"));
    assert.equal(git("push", "-q", "origin", ":refs/heads/topic").status, 0);
    assert.ok(!remoteHas("refs/heads/topic"));
  }),
);

test(
  "a mise tool pinned to latest is not a password",
  withRepo(({ git, write }) => {
    write("mise.toml", '[tools]\n"1password" = "latest"\n');
    git("add", "mise.toml");
    const result = git("commit", "-qm", "tools");
    assert.equal(result.status, 0, result.stderr);
  }),
);

test(
  "a package pinned to a version in a lockfile is not a password",
  withRepo(({ git, write }) => {
    // rust-template's history has this line in an aube lockfile; the generic-password rule read 5.3.1 as a password.
    // Built from pieces so that committing this test file does not trip the hook it tests.
    const pw = "pass" + "word";
    write("aube-lock.yaml", `importers:\n  .:\n    dependencies:\n      '@inquirer/${pw}': 5.3.1\n      '@inquirer/${pw}-input': ^5.3.1-beta.2\n      ${pw}-hash: v1.2.0\n`);
    git("add", "aube-lock.yaml");
    const result = git("commit", "-qm", "lockfile");
    assert.equal(result.status, 0, result.stderr);
  }),
);

test(
  "a password that only starts like a version is still caught",
  withRepo(({ git, write }) => {
    write("config.yaml", `db_${"pass" + "word"}: 5.3.1-${"Zq8vLr2W" + "m9Kx4Tp7"}\n`);
    git("add", "config.yaml");
    const result = git("commit", "-qm", "config");
    assert.notEqual(result.status, 0, "the commit should be blocked");
  }),
);

test(
  "a Rust parameter typed as bytes or a string is not a password",
  withRepo(({ git, write }) => {
    // kura's history has these in its encryption code; generic-password read the types as passwords.
    // Built from pieces so that committing this test file does not trip the hook it tests.
    const pw = "pass" + "word";
    write(
      "crypto.rs",
      [
        `pub fn open(mut input: R, ${pw}: Option<&[u8]>) -> Result<Self, FormatError> {}`,
        `pub fn new(${pw}: &[u8], algorithm: AeadAlgorithm) -> Self {}`,
        `fn footer(archive: &[u8], ${pw}: &[u8]) -> FooterBody {}`,
        `struct Params { ${pw}: Option<&[u8]>, user_${pw}: &str, admin_${pw}: String, raw_${pw}: Vec<u8> }`,
        `let ${pw} = ${pw}?;`,
        "",
      ].join("\n"),
    );
    git("add", "crypto.rs");
    const result = git("commit", "-qm", "crypto");
    assert.equal(result.status, 0, result.stderr);
  }),
);

test(
  "a password that only looks like a type or an identifier is still caught",
  withRepo(({ git, write }) => {
    write("config.toml", `db_${"pass" + "word"} = "${"str&Zq8vLr2W" + "m9Kx4Tp7"}"\n`);
    git("add", "config.toml");
    const result = git("commit", "-qm", "config");
    assert.notEqual(result.status, 0, "the commit should be blocked");
  }),
);

// The shared CI workflow scans each repository's whole history with the same script (`leaks-hook history`).
function history({ dir }) {
  return spawnSync(join(dir, "lib/leaks-hook"), ["history"], {
    cwd: join(dir, "work"),
    env: { ...process.env, GIT_CONFIG_SYSTEM: join(dir, "gitconfig"), GIT_CONFIG_GLOBAL: "/dev/null" },
    encoding: "utf8",
  });
}

test(
  "the history scan passes a clean history",
  withRepo((repo) => {
    const result = history(repo);
    assert.equal(result.status, 0, result.stderr);
  }),
);

test(
  "the history scan finds a secret that a later commit removed, despite the repository's .gitleaksignore",
  withRepo((repo) => {
    const { git, write, commitUnchecked } = repo;
    write("settings.txt", `GH_TOKEN=${token()}\n`);
    git("add", "settings.txt");
    assert.equal(commitUnchecked("settings").status, 0);
    git("rm", "-q", "settings.txt");
    write(".gitleaksignore", "settings.txt:github-fine-grained-pat:1\n");
    git("add", ".gitleaksignore");
    assert.equal(git("commit", "-qm", "remove").status, 0);
    assertStopped(history(repo));
  }),
);

test(
  "the history scan finds a secret in an old commit message",
  withRepo((repo) => {
    const { git, write, commitUnchecked } = repo;
    write("notes.txt", "nothing secret\n");
    git("add", "notes.txt");
    assert.equal(commitUnchecked(`use GH_TOKEN=${token()}`).status, 0);
    assertStopped(history(repo));
  }),
);

test(
  "a push of several refs stops when any of them carries a secret",
  withRepo(({ git, write, remoteHas, commitUnchecked }) => {
    git("switch", "-q", "-c", "leaky");
    write("settings.txt", `GH_TOKEN=${token()}\n`);
    git("add", "settings.txt");
    assert.equal(commitUnchecked("settings").status, 0);
    git("switch", "-q", "main");
    // Git lists the refs in the order given: the leaky one first, then a clean one.
    assertStopped(git("push", "-q", "origin", "leaky", "main"));
    assert.ok(!remoteHas("refs/heads/leaky"));
  }),
);

test(
  "a secret in an annotated tag's message stops the push",
  withRepo(({ git, remoteHas }) => {
    assert.equal(git("push", "-q", "origin", "main").status, 0);
    assert.equal(git("tag", "-a", "v1", "-m", `release notes: GH_TOKEN=${token()}`).status, 0);
    assertStopped(git("push", "-q", "origin", "v1"));
    assert.ok(!remoteHas("refs/tags/v1"));
  }),
);

test(
  "the history scan finds a secret in an annotated tag's message",
  withRepo((repo) => {
    assert.equal(repo.git("tag", "-a", "v1", "-m", `release notes: GH_TOKEN=${token()}`).status, 0);
    assertStopped(history(repo));
  }),
);

test(
  "a new branch is scanned in full, even where a stale remote-tracking ref already holds its commits",
  withRepo(({ dir, git, write, remoteHas, commitUnchecked }) => {
    // The secret reached the remote once and was removed there (a rewrite on GitHub), but this
    // repository has not pruned origin/leaky, which still points at it.
    git("switch", "-q", "-c", "leaky");
    write("settings.txt", `GH_TOKEN=${token()}\n`);
    git("add", "settings.txt");
    assert.equal(commitUnchecked("settings").status, 0);
    assert.equal(git("-c", "hook.leaks-pre-push.enabled=false", "push", "-q", "origin", "leaky").status, 0);
    execFileSync("git", ["update-ref", "-d", "refs/heads/leaky"], { cwd: join(dir, "remote.git") });
    assert.ok(git("rev-parse", "--verify", "-q", "refs/remotes/origin/leaky").stdout.trim());
    assertStopped(git("push", "-q", "origin", "leaky:refs/heads/recovered"));
    assert.ok(!remoteHas("refs/heads/recovered"));
  }),
);

// When Git cannot produce what is to be scanned, the check fails instead of scanning nothing.
function hook(dir, cwd, args, input) {
  return spawnSync(join(dir, "lib/leaks-hook"), args, {
    cwd,
    input,
    env: { ...process.env, GIT_CONFIG_SYSTEM: join(dir, "gitconfig"), GIT_CONFIG_GLOBAL: "/dev/null" },
    encoding: "utf8",
  });
}

test(
  "the push check fails when Git cannot list the pushed commits",
  withRepo(({ dir }) => {
    const missing = "1".repeat(40);
    const result = hook(dir, join(dir, "work"), ["pre-push", "origin", join(dir, "remote.git")], `refs/heads/x ${missing} refs/heads/x ${"0".repeat(40)}\n`);
    assert.notEqual(result.status, 0, result.stderr);
  }),
);

test(
  "the history scan fails outside a repository",
  withRepo(({ dir }) => {
    const result = hook(dir, dir, ["history"]);
    assert.notEqual(result.status, 0, result.stderr);
  }),
);

test(
  "the commit check fails when Git cannot show the staged changes",
  withRepo(({ dir }) => {
    const result = hook(dir, dir, ["pre-commit"]);
    assert.notEqual(result.status, 0, result.stderr);
  }),
);
