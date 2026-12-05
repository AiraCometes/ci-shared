// Checks that leaks/leaks.toml catches every credential the coding agents and their tools handle.
// Values are generated to look like real ones at run time, so this file holds no secret.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const CONFIG = resolve(import.meta.dirname, "../leaks/leaks.toml");
const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

function chars(length, alphabet = ALNUM) {
  const bytes = randomBytes(length);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

const b64url = (value) => Buffer.from(value).toString("base64url");
const ed25519Pkcs8 = () =>
  generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
// T3's pairing codes use this alphabet (pingdotgg/t3code packages/contracts/src/auth.ts).
const PAIRING_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

const CASES = [
  {
    name: "GitHub fine-grained token (GH_TOKEN)",
    rule: "github-fine-grained-pat",
    text: () => `GH_TOKEN=github_pat_${chars(22)}_${chars(59)}\n`,
  },
  {
    name: "1Password service account token",
    rule: "1password-service-account-token",
    text: () =>
      `OP_SERVICE_ACCOUNT_TOKEN=ops_${b64url(JSON.stringify({ signInAddress: "my.1password.com", userAuth: { method: "SRPg-4096", alg: "PBES2g-HS256", iterations: 650000, salt: chars(22) }, email: `${chars(10).toLowerCase()}@1passwordserviceaccounts.com`, srpX: chars(64), muk: { alg: "A256GCM", ext: true, k: chars(43), key_ops: ["encrypt", "decrypt"], kty: "oct", kid: "mp" }, secretKey: `A3-${chars(6)}-${chars(11)}-${chars(5)}-${chars(5)}-${chars(5)}`, throttleSecret: { seed: chars(64), uuid: chars(26) }, deviceUuid: chars(26) }))}\n`,
  },
  {
    name: "Codex login JWT",
    rule: "jwt",
    text: () =>
      `"access_token": "${b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64url(JSON.stringify({ sub: chars(24), exp: 1900000000, scope: chars(30) }))}.${chars(86)}"\n`,
  },
  {
    name: "Claude subscription OAuth token",
    rule: "anthropic-oauth-token",
    text: () => `CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-${chars(95)}\n`,
  },
  {
    name: "Google OAuth access token (agy)",
    rule: "google-oauth-access-token",
    text: () => `"access_token": "ya29.${chars(150)}"\n`,
  },
  {
    name: "Google OAuth refresh token (agy)",
    rule: "google-oauth-refresh-token",
    text: () => `"refresh_token": "1//0${chars(100)}"\n`,
  },
  {
    name: "Context7 API key",
    rule: "context7-api-key",
    text: () => `"Authorization": "Bearer ctx7sk-${randomUUID()}"\n`,
  },
  {
    name: "Exa API key in an environment file",
    rule: "exa-api-key",
    text: () => `EXA_API_KEY=${randomUUID()}\n`,
  },
  {
    name: "Exa API key in an MCP header",
    rule: "exa-api-key",
    text: () => `"headers": { "x-api-key": "${randomUUID()}" }\n`,
  },
  {
    name: "Exa API key in an MCP URL",
    rule: "exa-api-key",
    text: () => `"url": "https://mcp.exa.ai/mcp?exaApiKey=${randomUUID()}"\n`,
  },
  // Codex's auth.json (openai/codex codex-rs/login/src/auth/storage.rs). Its refresh tokens are opaque.
  {
    name: "Codex refresh token in auth.json",
    rule: "agent-credential-field",
    text: () => `{ "tokens": { "refresh_token": "rt.1.${chars(60)}" } }\n`,
  },
  {
    name: "Codex personal access token in auth.json",
    rule: "agent-credential-field",
    text: () => `{ "personal_access_token": "at-${chars(48)}" }\n`,
  },
  {
    name: "Codex personal access token in CODEX_ACCESS_TOKEN",
    rule: "codex-access-token",
    text: () => `CODEX_ACCESS_TOKEN=at-${chars(48)}\n`,
  },
  {
    name: "Codex agent identity private key in auth.json",
    rule: "agent-credential-field",
    text: () => `{ "agent_identity": { "agent_private_key": "${ed25519Pkcs8()}" } }\n`,
  },
  {
    name: "Codex Bedrock AWS secret access key in auth.json",
    rule: "agent-credential-field",
    text: () => `{ "bedrock_access_keys": { "secret_access_key": "${chars(40)}" } }\n`,
  },
  // Claude Code keeps MCP servers' OAuth tokens in .credentials.json under mcpOAuth, in each server's own format.
  {
    name: "Claude Code MCP OAuth token",
    rule: "agent-credential-field",
    text: () => `{ "mcpOAuth": { "linear|${chars(8)}": { "accessToken": "${chars(40)}:${chars(40)}" } } }\n`,
  },
  // Pi's auth.json (earendil-works/pi packages/coding-agent/src/core/auth-storage.ts).
  // Several of its OAuth providers (xAI, Kimi, Meta, Radius) issue opaque tokens.
  {
    name: "Pi OAuth credential with opaque tokens",
    rule: "pi-oauth-credential",
    text: () => `{\n  "xai": {\n    "type": "oauth",\n    "access": "${chars(64)}",\n    "refresh": "${chars(64)}",\n    "expires": 1900000000000\n  }\n}\n`,
  },
  {
    name: "Pi API key credential",
    rule: "pi-api-key-credential",
    text: () => `{\n  "kimi": {\n    "type": "api_key",\n    "key": "${chars(48)}"\n  }\n}\n`,
  },
  // T3's bearer sessions (`t3 auth session issue`): base64url JSON claims and an HMAC-SHA256, not a JWT.
  {
    name: "T3 session bearer token",
    rule: "t3-session-token",
    text: () =>
      `Authorization: Bearer ${b64url(JSON.stringify({ v: 1, sid: randomUUID(), sub: "cli", method: "bearer-session-token", iat: 1764900000000, exp: 1796436000000, scopes: ["read"] }))}.${randomBytes(32).toString("base64url")}\n`,
  },
  {
    name: "T3 pairing link",
    rule: "t3-pairing-token",
    text: () => `https://t3.example.ts.net/pair#token=${chars(12, PAIRING_ALPHABET)}\n`,
  },
];

function scan(text) {
  const dir = mkdtempSync(join(tmpdir(), "leaks-rules-"));
  try {
    writeFileSync(join(dir, "sample.txt"), text);
    const report = join(dir, "report.json");
    execFileSync(
      "betterleaks",
      ["dir", join(dir, "sample.txt"), "--config", CONFIG, "--report-format", "json", "--report-path", report, "--exit-code", "0", "--no-banner", "--log-level", "error"],
      { stdio: "pipe" },
    );
    return JSON.parse(readFileSync(report, "utf8")).map((finding) => finding.RuleID);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

for (const c of CASES) {
  test(`Betterleaks catches: ${c.name}`, () => {
    assert.ok(scan(c.text()).includes(c.rule), `expected rule ${c.rule}`);
  });
}

test("Betterleaks leaves a bare UUID alone", () => {
  assert.deepEqual(scan(`request_id=${randomUUID()}\n`), []);
});

test("Betterleaks leaves short access settings and placeholders alone", () => {
  assert.deepEqual(scan(`{ "access": "read-write", "refresh_token": "<refresh-token>", "type": "oauth" }\n`), []);
});
