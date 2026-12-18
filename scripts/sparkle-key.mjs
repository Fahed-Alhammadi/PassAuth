#!/usr/bin/env node
// The Mac app's Sparkle update key, taken from the project's ONE update key: the desktop updater key
// (TAURI_SIGNING_PRIVATE_KEY, a password-protected minisign Ed25519 key; its public half is
// plugins.updater.pubkey in desktop/src-tauri/tauri.conf.json). Sparkle signs with the same Ed25519 key, in
// its own form: the public key as base64 of the raw 32 bytes (SUPublicEDKey in desktop/macos/project.yml),
// the private key as base64 of the 32-byte seed (generate_appcast/sign_update `--ed-key-file -`).
//
//   node scripts/sparkle-key.mjs public
//       Prints SUPublicEDKey, derived from tauri.conf.json (no secret needed).
//   node scripts/sparkle-key.mjs private --expect <SUPublicEDKey>
//       Reads TAURI_SIGNING_PRIVATE_KEY (base64 of the minisign key file, as the GitHub secret holds it, or a
//       path to that file) and TAURI_SIGNING_PRIVATE_KEY_PASSWORD from the environment, opens the key and
//       writes the seed (Sparkle's private key form) to stdout, for a pipe into Sparkle's tools only.
//       Refuses (exit 1, nothing on stdout) unless the key's public half equals BOTH tauri.conf.json's pubkey
//       and --expect (the app's SUPublicEDKey), so a release can't sign updates the installed apps reject.
//
// The key is never written to disk. Run `private` only with stdout piped into Sparkle's tools: the seed is
// not the secret's text, so GitHub Actions would not mask it in a log.
//
// Minisign secret key file (after the base64 of the text, its second line, base64 again):
//   "Ed" "Sc"|"\0\0" "B2" salt[32] opslimit[8 LE] memlimit[8 LE] then 104 bytes XORed with
//   scrypt(password, salt) when "Sc": keyid[8] seed[32] pk[32] checksum[32]. Public key: "Ed" keyid[8] pk[32].
import { createPrivateKey, createPublicKey, scryptSync } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CONFIG =
  process.env.TAURI_UPDATE_KEY_CONFIG ||
  join(dirname(fileURLToPath(import.meta.url)), '..', 'desktop', 'src-tauri', 'tauri.conf.json');

const fail = (message) => {
  console.error(`::error::${message}`);
  process.exit(1);
};

/** The bytes of a minisign key file given as Tauri stores it: base64 of the text file. */
function minisignBytes(base64Text, what) {
  const text = Buffer.from(base64Text.trim(), 'base64').toString('utf8');
  const line = text.split('\n')[1];
  if (!text.startsWith('untrusted comment:') || !line) fail(`${what} is not a minisign key (base64 of the key file)`);
  return Buffer.from(line.trim(), 'base64');
}

/** The minisign public key in tauri.conf.json: { keyId, pk }. */
export function configuredPublicKey(config = CONFIG) {
  const pubkey = JSON.parse(readFileSync(config, 'utf8'))?.plugins?.updater?.pubkey;
  if (typeof pubkey !== 'string') fail(`no plugins.updater.pubkey in ${config}`);
  const b = minisignBytes(pubkey, 'plugins.updater.pubkey');
  if (b.length !== 42 || b.subarray(0, 2).toString() !== 'Ed') fail('plugins.updater.pubkey is not an Ed25519 minisign key');
  return { keyId: b.subarray(2, 10), pk: b.subarray(10, 42) };
}

/** libsodium's crypto_pwhash_scryptsalsa208sha256 parameter choice (pickparams), as minisign uses it. */
export function scryptParams(opslimit, memlimit) {
  const r = 8;
  let ops = opslimit < 32768 ? 32768 : opslimit;
  let p;
  let maxN;
  if (ops < memlimit / 32) {
    p = 1;
    maxN = ops / (r * 4);
  } else {
    maxN = memlimit / (r * 128);
  }
  let logN = 1;
  for (; logN < 63; logN++) if (2 ** logN > maxN / 2) break;
  if (p === undefined) {
    let maxrp = Math.floor(ops / 4 / 2 ** logN);
    if (maxrp > 0x3fffffff) maxrp = 0x3fffffff;
    p = Math.max(1, Math.floor(maxrp / r));
  }
  return { N: 2 ** logN, r, p };
}

/** Opens the minisign secret key: { keyId, seed, pk }, with the seed's public key checked against pk. */
export function openSecretKey(base64Text, password) {
  const b = minisignBytes(base64Text, 'TAURI_SIGNING_PRIVATE_KEY');
  if (b.length !== 158 || b.subarray(0, 2).toString() !== 'Ed' || b.subarray(4, 6).toString() !== 'B2') {
    fail('TAURI_SIGNING_PRIVATE_KEY is not an Ed25519 minisign secret key');
  }
  const kdf = b.subarray(2, 4).toString('latin1');
  const salt = b.subarray(6, 38);
  const opslimit = Number(b.readBigUInt64LE(38));
  const memlimit = Number(b.readBigUInt64LE(46));
  let body = Buffer.from(b.subarray(54));
  if (kdf === 'Sc') {
    const { N, r, p } = scryptParams(opslimit, memlimit);
    const stream = scryptSync(password ?? '', salt, body.length, { N, r, p, maxmem: 128 * N * r * p + 32 * 1024 * 1024 });
    body = Buffer.from(body.map((x, i) => x ^ stream[i]));
  } else if (kdf !== '\0\0') {
    fail('TAURI_SIGNING_PRIVATE_KEY uses an unknown key derivation');
  }
  const keyId = body.subarray(0, 8);
  const seed = body.subarray(8, 40);
  const pk = body.subarray(40, 72);
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const derived = createPublicKey(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }))
    .export({ type: 'spki', format: 'der' })
    .subarray(-32);
  // A wrong password gives random bytes here: the seed's public key then differs from the stored one.
  if (!derived.equals(pk)) fail('TAURI_SIGNING_PRIVATE_KEY could not be opened (wrong TAURI_SIGNING_PRIVATE_KEY_PASSWORD?)');
  return { keyId, seed, pk };
}

function main() {
  const [mode, flag, expect] = process.argv.slice(2);
  const configured = configuredPublicKey();
  if (mode === 'public') {
    process.stdout.write(`${configured.pk.toString('base64')}\n`);
    return;
  }
  if (mode !== 'private' || flag !== '--expect' || !expect) {
    console.error('usage: sparkle-key.mjs public | private --expect <SUPublicEDKey>');
    process.exit(2);
  }
  let secret = process.env.TAURI_SIGNING_PRIVATE_KEY ?? '';
  if (!secret.trim()) fail('TAURI_SIGNING_PRIVATE_KEY is not set');
  if (!secret.trim().startsWith('dW50') && existsSync(secret.trim())) secret = readFileSync(secret.trim(), 'utf8');
  const key = openSecretKey(secret, process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD);
  if (!key.pk.equals(configured.pk) || !key.keyId.equals(configured.keyId)) {
    fail(`TAURI_SIGNING_PRIVATE_KEY does not match plugins.updater.pubkey in ${CONFIG}`);
  }
  if (key.pk.toString('base64') !== expect.trim()) {
    fail("The update key does not match the app's SUPublicEDKey: installed Macs would reject this update");
  }
  console.error(`Update key matches SUPublicEDKey ${expect.trim()}`);
  process.stdout.write(`${key.seed.toString('base64')}\n`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
