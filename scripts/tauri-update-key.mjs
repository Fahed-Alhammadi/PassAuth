#!/usr/bin/env node
// Converts the project's update key (UPDATE_SIGNING_KEY, an Ed25519 private key in PEM) into the key
// format of the Tauri updater (minisign), for `tauri build` (tauri-action) on Windows and Linux:
//   node scripts/tauri-update-key.mjs --out FILE < Keys/UPDATE_SIGNING_KEY.pem
// Writes the private key in Tauri's format (the value of TAURI_SIGNING_PRIVATE_KEY, with an empty
// TAURI_SIGNING_PRIVATE_KEY_PASSWORD; Tauri also takes the file's path there) to FILE, mode 0600.
// The private key is never printed. In GitHub Actions it is masked first (`::add-mask::`), because
// it differs from the UPDATE_SIGNING_KEY secret and would not be masked otherwise. Exits 1, writing no
// private key, when the key's public half differs from plugins.updater.pubkey in
// desktop/src-tauri/tauri.conf.json (TAURI_UPDATE_KEY_CONFIG overrides the path, for tests), so a release
// can't ship updates that the installed apps reject. The Mac app's Sparkle feed is signed with the same key
// (scripts/sparkle-key.mjs, native Mac app).
//
// Adapted from RemoteSSH's script (code only; each project has its own key). One difference: PassAuth's key
// was made by `tauri signer generate` (until 2026-12-18 the secret held it in that form), so its minisign key
// id is random, not derived from the public key. The key id is taken from tauri.conf.json, after the public
// key itself is checked: installed apps compare the key id in each signature with the one they ship.
//
// The Ed25519 key itself is unchanged, only re-wrapped. Tauri's signer only takes an encrypted
// minisign key ("Key is not encrypted" otherwise), so the key is wrapped with scrypt and an empty
// password, as `tauri signer generate` does when no password is given: the password adds nothing,
// the key stays as secret as the file holding it. The salt is random, so the private key file differs
// on every run; the public key does not.
// Format (minisign): "Ed" "Sc" "B2" salt[32] opslimit[8] memlimit[8], then keyid[8] seed+pk[64]
// blake2b-256("Ed" keyid seed+pk)[32] XORed with scrypt(password, salt); public key "Ed" keyid[8]
// pk[32]. Tauri stores both as base64 of the minisign text file.
import { createPrivateKey, createPublicKey, randomBytes, scryptSync } from 'node:crypto';
import { closeSync, fchmodSync, openSync, readFileSync, writeSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CONFIG =
  process.env.TAURI_UPDATE_KEY_CONFIG ||
  join(dirname(fileURLToPath(import.meta.url)), '..', 'desktop', 'src-tauri', 'tauri.conf.json');

// BLAKE2b (RFC 7693) with a chosen digest length; node:crypto only has the 512-bit variant.
const IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
// minisign's "interactive" scrypt limits; with its parameter choice they mean N = 2^15, r = 8, p = 1.
const OPSLIMIT = 1048576n;
const MEMLIMIT = 33554432n;
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

const M64 = (1n << 64n) - 1n;
const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & M64;

export function blake2b(data, outlen) {
  const h = IV.slice();
  h[0] ^= 0x01010000n ^ BigInt(outlen);
  const blocks = Math.max(1, Math.ceil(data.length / 128));
  for (let b = 0; b < blocks; b++) {
    const block = Buffer.alloc(128);
    data.copy(block, 0, b * 128, Math.min(data.length, (b + 1) * 128));
    const m = Array.from({ length: 16 }, (_, i) => block.readBigUInt64LE(i * 8));
    const last = b === blocks - 1;
    const t = BigInt(last ? data.length : (b + 1) * 128);
    const v = [...h, ...IV];
    v[12] ^= t & M64;
    v[13] ^= t >> 64n;
    if (last) v[14] ^= M64;
    const g = (a, bb, c, d, x, y) => {
      v[a] = (v[a] + v[bb] + x) & M64;
      v[d] = rotr(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & M64;
      v[bb] = rotr(v[bb] ^ v[c], 24n);
      v[a] = (v[a] + v[bb] + y) & M64;
      v[d] = rotr(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & M64;
      v[bb] = rotr(v[bb] ^ v[c], 63n);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10];
      g(0, 4, 8, 12, m[s[0]], m[s[1]]);
      g(1, 5, 9, 13, m[s[2]], m[s[3]]);
      g(2, 6, 10, 14, m[s[4]], m[s[5]]);
      g(3, 7, 11, 15, m[s[6]], m[s[7]]);
      g(0, 5, 10, 15, m[s[8]], m[s[9]]);
      g(1, 6, 11, 12, m[s[10]], m[s[11]]);
      g(2, 7, 8, 13, m[s[12]], m[s[13]]);
      g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }
  const out = Buffer.alloc(64);
  h.forEach((w, i) => out.writeBigUInt64LE(w, i * 8));
  return out.subarray(0, outlen);
}

/** The minisign public key in tauri.conf.json, as bytes: "Ed" keyid[8] pk[32]. */
export function configuredKey(config = CONFIG) {
  const pubkey = JSON.parse(readFileSync(config, 'utf8'))?.plugins?.updater?.pubkey;
  if (typeof pubkey !== 'string') throw new Error(`no plugins.updater.pubkey in ${config}`);
  const line = Buffer.from(pubkey, 'base64').toString('utf8').split('\n')[1] ?? '';
  const b = Buffer.from(line.trim(), 'base64');
  if (b.length !== 42 || b.subarray(0, 2).toString() !== 'Ed') throw new Error('plugins.updater.pubkey is not an Ed25519 minisign key');
  return { pubkey, keyId: b.subarray(2, 10), pk: b.subarray(10, 42) };
}

/** Tauri's form of the keys made from an Ed25519 private key (PEM), with the key id of tauri.conf.json. */
export function tauriKeys(pem, configured = configuredKey()) {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('UPDATE_SIGNING_KEY is not an Ed25519 key');
  const jwk = key.export({ format: 'jwk' });
  const seed = Buffer.from(jwk.d, 'base64url');
  const pk = Buffer.from(jwk.x, 'base64url');
  // The public key the PEM itself carries must be the one derived from the seed.
  const spki = createPublicKey(key).export({ type: 'spki', format: 'der' });
  if (seed.length !== 32 || pk.length !== 32 || !spki.subarray(-32).equals(pk)) throw new Error('malformed Ed25519 key');

  const ed = Buffer.from('Ed');
  if (!configured.pk.equals(pk)) throw new Error(`UPDATE_SIGNING_KEY does not match plugins.updater.pubkey in ${CONFIG}`);
  const keyId = Buffer.from(configured.keyId);
  const keyIdHex = Buffer.from(keyId).reverse().toString('hex').toUpperCase();
  const sk = Buffer.concat([seed, pk]);
  const salt = randomBytes(32);
  const limits = Buffer.alloc(16);
  limits.writeBigUInt64LE(OPSLIMIT, 0);
  limits.writeBigUInt64LE(MEMLIMIT, 8);
  const plain = Buffer.concat([keyId, sk, blake2b(Buffer.concat([ed, keyId, sk]), 32)]);
  const stream = scryptSync('', salt, plain.length, SCRYPT);
  const secret = Buffer.concat([
    ed,
    Buffer.from('Sc'),
    Buffer.from('B2'),
    salt,
    limits,
    plain.map((b, i) => b ^ stream[i]),
  ]);
  const publicKey = Buffer.concat([ed, keyId, pk]);
  const text = (comment, bytes) => `untrusted comment: ${comment}\n${bytes.toString('base64')}\n`;
  return {
    privateKey: Buffer.from(text('rsign encrypted secret key', secret)).toString('base64'),
    publicKey: Buffer.from(text(`minisign public key: ${keyIdHex}`, publicKey)).toString('base64'),
  };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length !== 2 || args[0] !== '--out' || !args[1]) {
    console.error('usage: tauri-update-key.mjs --out FILE < UPDATE_SIGNING_KEY.pem');
    process.exit(2);
  }
  const out = args[1];
  const pem = readFileSync(0, 'utf8');
  if (!pem.trim()) {
    console.error('No key on stdin (UPDATE_SIGNING_KEY, Ed25519 PEM).');
    process.exit(1);
  }
  let keys;
  try {
    keys = tauriKeys(pem);
  } catch (e) {
    console.error(`::error::${e.message}`);
    process.exit(1);
  }
  const { privateKey, publicKey } = keys;
  // Before anything else is printed: GitHub only masks values it was told about.
  if (process.env.GITHUB_ACTIONS) process.stdout.write(`::add-mask::${privateKey}\n`);
  console.error(`Public key: ${publicKey}`);
  const configured = JSON.parse(readFileSync(CONFIG, 'utf8'))?.plugins?.updater?.pubkey;
  if (configured !== publicKey) {
    console.error(`::error::UPDATE_SIGNING_KEY does not match plugins.updater.pubkey in ${CONFIG}`);
    process.exit(1);
  }
  const fd = openSync(out, 'w', 0o600);
  try {
    // An existing file keeps its mode on open: narrow it before the key goes in.
    fchmodSync(fd, 0o600);
    writeSync(fd, privateKey);
  } finally {
    closeSync(fd);
  }
  console.error(`Wrote the private key to ${out}.`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
