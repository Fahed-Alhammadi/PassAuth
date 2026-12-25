// Checks the addons.mozilla.org API key (secrets AMO_JWT_ISSUER / AMO_JWT_SECRET): signs in and prints the account
// and, if it exists yet, the PassAuth add-on's listing status. Uploads nothing. Run by extension.yml's manual run.
// Usage: AMO_JWT_ISSUER=… AMO_JWT_SECRET=… node scripts/amo-check.mjs
//        … node scripts/amo-check.mjs --has X.Y.Z   (exit 0: that version is uploaded with its source; 3: it isn't;
//        else: no answer, or its source archive is missing)
import { createHmac, randomUUID } from "node:crypto";
import { GECKO_ID } from "../extension/firefox-manifest.mjs";

const { AMO_JWT_ISSUER: iss, AMO_JWT_SECRET: secret } = process.env;
if (!iss || !secret) throw new Error("AMO_JWT_ISSUER and AMO_JWT_SECRET must be set");
const API = process.env.AMO_API ?? "https://addons.mozilla.org/api/v5"; // another address only in tests

// AMO's JWT: HS256, issuer = API key, a unique jti, at most 5 minutes long.
const b64 = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
function token() {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ iss, jti: randomUUID(), iat: now, exp: now + 60 })}`;
  return `${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`;
}
const get = (path) => fetch(`${API}${path}`, { headers: { authorization: `JWT ${token()}` } });

if (process.argv[2] === "--has") {
  const version = process.argv[3];
  if (!version) throw new Error("--has needs a version");
  // "v": look it up as a version number, never as an id.
  const res = await get(`/addons/addon/${encodeURIComponent(GECKO_ID)}/versions/v${encodeURIComponent(version)}/`);
  if (!res.ok && res.status !== 404) throw new Error(`AMO didn't say whether ${version} is uploaded: HTTP ${res.status}`);
  // web-ext sends the source archive after it made the version. If that failed, the version is there without it, and a
  // rerun must not call that done: AMO can't review a bundled add-on without its source.
  if (res.ok && (await res.json()).source === null) {
    console.error(`::error::Version ${version} is on addons.mozilla.org without its source archive. Add it there by hand: Developer Hub, the add-on, Manage Status & Versions, ${version}. The archive is in this run's artifact.`);
    process.exit(1);
  }
  console.log(res.ok ? `Version ${version} is already on addons.mozilla.org` : `Version ${version} isn't on addons.mozilla.org yet`);
  process.exit(res.ok ? 0 : 3);
}

const me = await get("/accounts/profile/");
if (!me.ok) throw new Error(`AMO sign-in failed: HTTP ${me.status} ${await me.text()}`);
const profile = await me.json();
console.log(`AMO sign-in OK: account ${profile.id} (${profile.name || profile.username})`);

const addon = await get(`/addons/addon/${encodeURIComponent(GECKO_ID)}/`);
if (addon.status === 404) console.log(`Add-on ${GECKO_ID}: not on AMO yet (the first release tag creates it).`);
else if (!addon.ok) throw new Error(`Reading the add-on failed: HTTP ${addon.status}`);
else {
  const a = await addon.json();
  console.log(`Add-on ${GECKO_ID}: status ${a.status}, current version ${a.current_version?.version ?? "none"}, ${a.url}`);
}
