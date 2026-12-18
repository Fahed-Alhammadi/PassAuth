#!/usr/bin/env node
// The Mac app's Sparkle update key, which is the project's ONE update key: UPDATE_SIGNING_KEY, an Ed25519
// private key in PEM (Keys/UPDATE_SIGNING_KEY.pem; secret of the `desktop-release` environment). The Windows/Linux
// updater uses the same key (scripts/tauri-update-key.mjs). Sparkle signs with it in its own form: the public key
// as base64 of the raw 32 bytes (SUPublicEDKey in desktop/macos/project.yml), the private key as base64 of the
// 32-byte seed (generate_appcast/sign_update `--ed-key-file -`).
//
//   node scripts/sparkle-key.mjs public
//       Prints SUPublicEDKey, derived from tauri.conf.json's plugins.updater.pubkey (no secret needed).
//   node scripts/sparkle-key.mjs private --expect <SUPublicEDKey>
//       Reads UPDATE_SIGNING_KEY (the PEM text, or a path to the .pem file) from the environment and writes the
//       seed (Sparkle's private key form) to stdout, for a pipe into Sparkle's tools only. Refuses (exit 1,
//       nothing on stdout) unless the key's public half equals BOTH tauri.conf.json's pubkey and --expect (the
//       app's SUPublicEDKey), so a release can't sign updates the installed apps reject.
//
// The key is never written to disk. Run `private` only with stdout piped into Sparkle's tools: the seed is
// not the secret's text, so GitHub Actions would not mask it in a log.
// Until 2026-12-18 the key was kept in Tauri's minisign form (TAURI_SIGNING_PRIVATE_KEY + _PASSWORD); it was
// converted to PEM unchanged, so the public keys in the installed apps stay the same.
import { createPrivateKey, createPublicKey } from 'node:crypto';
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

/** Opens UPDATE_SIGNING_KEY (Ed25519 PEM): { seed, pk }, with the PEM's public key checked against the seed. */
export function openUpdateKey(pem) {
  let key;
  try {
    key = createPrivateKey(pem);
  } catch {
    fail('UPDATE_SIGNING_KEY is not a PEM private key');
  }
  if (key.asymmetricKeyType !== 'ed25519') fail('UPDATE_SIGNING_KEY is not an Ed25519 key');
  const jwk = key.export({ format: 'jwk' });
  const seed = Buffer.from(jwk.d, 'base64url');
  const pk = Buffer.from(jwk.x, 'base64url');
  const spki = createPublicKey(key).export({ type: 'spki', format: 'der' });
  if (seed.length !== 32 || pk.length !== 32 || !spki.subarray(-32).equals(pk)) fail('UPDATE_SIGNING_KEY is malformed');
  return { seed, pk };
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
  let secret = process.env.UPDATE_SIGNING_KEY ?? '';
  if (!secret.trim()) fail('UPDATE_SIGNING_KEY is not set');
  if (!secret.includes('-----BEGIN') && existsSync(secret.trim())) secret = readFileSync(secret.trim(), 'utf8');
  const key = openUpdateKey(secret);
  if (!key.pk.equals(configured.pk)) fail(`UPDATE_SIGNING_KEY does not match plugins.updater.pubkey in ${CONFIG}`);
  if (key.pk.toString('base64') !== expect.trim()) {
    fail("The update key does not match the app's SUPublicEDKey: installed Macs would reject this update");
  }
  console.error(`Update key matches SUPublicEDKey ${expect.trim()}`);
  process.stdout.write(`${key.seed.toString('base64')}\n`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
