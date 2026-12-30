#!/usr/bin/env node
// Moves a version from Google Play's internal testing to production, for everyone: the same build, never a new one.
//   PLAY_SERVICE_ACCOUNT_JSON=... node scripts/play-promote.mjs X.Y.Z
// Its "What's new" texts come along. Run again, a version that is already in production is left alone.
import { createSign } from "node:crypto";

const version = process.argv[2] ?? "";
const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
if (!m) {
  console.error("usage: play-promote.mjs X.Y.Z");
  process.exit(64);
}
// As android/buildSrc/src/main/kotlin/AppVersion.kt counts it.
const code = String(m[1] * 1_000_000 + m[2] * 1_000 + Number(m[3]));
const API = process.env.PLAY_API ?? "https://androidpublisher.googleapis.com";
const OAUTH = process.env.PLAY_OAUTH ?? "https://oauth2.googleapis.com/token";
const app = `${API}/androidpublisher/v3/applications/io.passauth.app`;

async function call(url, options = {}) {
  const r = await fetch(url, { ...options, signal: AbortSignal.timeout(60_000) });
  const text = await r.text();
  if (!r.ok) throw new Error(`${options.method ?? "GET"} ${new URL(url).pathname}: ${r.status} ${text.slice(0, 500)}`);
  return text ? JSON.parse(text) : {};
}

async function signIn() {
  const account = JSON.parse(process.env.PLAY_SERVICE_ACCOUNT_JSON ?? "{}");
  if (!account.private_key) throw new Error("PLAY_SERVICE_ACCOUNT_JSON is not set");
  const now = Math.floor(Date.now() / 1000);
  const part = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const claims = { iss: account.client_email, scope: "https://www.googleapis.com/auth/androidpublisher", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 };
  const text = `${part({ alg: "RS256", typ: "JWT" })}.${part(claims)}`;
  const assertion = `${text}.${createSign("RSA-SHA256").update(text).sign(account.private_key, "base64url")}`;
  const { access_token: token } = await call(OAUTH, { method: "POST", body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }) });
  if (!token) throw new Error("Google sign-in gave no access token");
  if (process.env.GITHUB_ACTIONS) console.log(`::add-mask::${token}`);
  return { authorization: `Bearer ${token}`, "content-type": "application/json" };
}

try {
  const headers = await signIn();
  const { id } = await call(`${app}/edits`, { method: "POST", headers, body: "{}" });
  const track = (name) => call(`${app}/edits/${id}/tracks/${name}`, { headers });
  const has = (t) => t.releases?.find((r) => r.versionCodes?.includes(code));
  if (has(await track("production"))?.status === "completed") {
    console.log(`${version} (${code}) is already in production`);
    process.exit(0);
  }
  const tested = has(await track("internal"));
  if (!tested) throw new Error(`${version} (${code}) is not in internal testing: nothing published`);
  const release = { name: tested.name, versionCodes: [code], status: "completed", releaseNotes: tested.releaseNotes };
  await call(`${app}/edits/${id}/tracks/production`, { method: "PUT", headers, body: JSON.stringify({ track: "production", releases: [release] }) });
  // Nothing changes in the store before this.
  await call(`${app}/edits/${id}:commit`, { method: "POST", headers });
  console.log(`${version} (${code}) goes to production, after Google's review`);
} catch (e) {
  console.error(`::error::${e.message}`);
  process.exit(1);
}
