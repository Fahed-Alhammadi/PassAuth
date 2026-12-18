// Tests of the update key scripts (scripts/tauri-update-key.mjs, scripts/sparkle-key.mjs), with throwaway keys
// only: the project's key never leaves Keys/ and the release environment.
//   node --test scripts/update-key.test.mjs
// With TAURI_BIN set (the Tauri CLI, as in CI), Tauri's own signer also signs a file with the converted key, and the
// signature is checked the way the installed apps check it (key id, prehashed Ed25519, trusted comment).
import { spawnSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, randomBytes, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const TAURI_KEY = join(here, 'tauri-update-key.mjs');
const SPARKLE_KEY = join(here, 'sparkle-key.mjs');
const { blake2b, configuredKey, tauriKeys } = await import(pathToFileURL(TAURI_KEY).href);

const dir = mkdtempSync(join(tmpdir(), 'update-key-test-'));
after(() => rmSync(dir, { recursive: true, force: true }));

function throwawayKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    pem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    seed: Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url'),
    pk: Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url'),
  };
}

/** A tauri.conf.json whose updater pubkey has a random key id, as `tauri signer generate` makes it. */
function configFor(pk, name) {
  const keyId = randomBytes(8);
  const hex = Buffer.from(keyId).reverse().toString('hex').toUpperCase();
  const text = `untrusted comment: minisign public key: ${hex}\n${Buffer.concat([Buffer.from('Ed'), keyId, pk]).toString('base64')}\n`;
  const pubkey = Buffer.from(text).toString('base64');
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify({ plugins: { updater: { pubkey } } }));
  return { file, keyId, pubkey };
}

const unwrap = (tauri) => {
  const [comment, payload] = Buffer.from(tauri, 'base64').toString('utf8').split('\n');
  return [comment, Buffer.from(payload, 'base64')];
};

const run = (script, args, env, input) =>
  spawnSync(process.execPath, [script, ...args], { input, encoding: 'utf8', env: { PATH: process.env.PATH, ...env } });

describe('tauri-update-key', () => {
  it('computes BLAKE2b-256 (RFC 7693 test vector)', () => {
    assert.equal(
      blake2b(Buffer.from('abc'), 32).toString('hex'),
      'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319',
    );
  });

  it('keeps the key id of tauri.conf.json and gives back its exact pubkey', () => {
    const { pem, pk } = throwawayKey();
    const config = configFor(pk, 'keep-id');
    const keys = tauriKeys(pem, configuredKey(config.file));
    assert.equal(keys.publicKey, config.pubkey);
    const [comment, sec] = unwrap(keys.privateKey);
    assert.equal(comment, 'untrusted comment: rsign encrypted secret key');
    assert.equal(sec.length, 158);
    assert.equal(sec.subarray(0, 6).toString(), 'EdScB2');
  });

  it('refuses a key that is not the one in tauri.conf.json, writing nothing', () => {
    const config = configFor(throwawayKey().pk, 'other');
    const out = join(dir, 'refused.key');
    const r = run(TAURI_KEY, ['--out', out], { TAURI_UPDATE_KEY_CONFIG: config.file }, throwawayKey().pem);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /does not match plugins\.updater\.pubkey/);
    assert.equal(existsSync(out), false);
  });

  it('writes the key file with mode 0600 and never prints the private key', () => {
    const { pem, pk } = throwawayKey();
    const config = configFor(pk, 'write');
    const out = join(dir, 'written.key');
    const r = run(TAURI_KEY, ['--out', out], { TAURI_UPDATE_KEY_CONFIG: config.file }, pem);
    assert.equal(r.status, 0, r.stderr);
    if (process.platform !== 'win32') assert.equal(statSync(out).mode & 0o777, 0o600);
    const written = readFileSync(out, 'utf8');
    assert.ok(!r.stdout.includes(written) && !r.stderr.includes(written));
  });

  it("signs with Tauri's own signer, and the signature checks out as in the installed apps", { skip: !process.env.TAURI_BIN && 'TAURI_BIN not set' }, () => {
    const { pem, pk } = throwawayKey();
    const config = configFor(pk, 'sign');
    const key = join(dir, 'sign.key');
    assert.equal(run(TAURI_KEY, ['--out', key], { TAURI_UPDATE_KEY_CONFIG: config.file }, pem).status, 0);
    const file = join(dir, 'update.bin');
    writeFileSync(file, randomBytes(100_000));
    const s = spawnSync(resolve(process.env.TAURI_BIN), ['signer', 'sign', '-f', key, '-p', '', file], {
      encoding: 'utf8',
      shell: process.platform === 'win32',
    });
    assert.equal(s.status, 0, s.stderr);
    const lines = Buffer.from(readFileSync(`${file}.sig`, 'utf8').trim(), 'base64').toString('utf8').split('\n');
    const sig = Buffer.from(lines[1], 'base64');
    const trusted = lines[2].replace(/^trusted comment: /, '');
    const pub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pk]), format: 'der', type: 'spki' });
    assert.equal(sig.subarray(0, 2).toString(), 'ED');
    assert.ok(sig.subarray(2, 10).equals(config.keyId), 'key id of tauri.conf.json');
    assert.ok(verify(null, blake2b(readFileSync(file), 64), pub, sig.subarray(10)), 'file signature');
    assert.ok(verify(null, Buffer.concat([sig.subarray(10), Buffer.from(trusted)]), pub, Buffer.from(lines[3], 'base64')), 'trusted comment');
    writeFileSync(file, randomBytes(100_000));
    assert.equal(verify(null, blake2b(readFileSync(file), 64), pub, sig.subarray(10)), false, 'another file is refused');
  });
});

// The Mac app's Sparkle key (native Mac app only; skipped on a branch without it).
describe('sparkle-key', { skip: !existsSync(SPARKLE_KEY) && 'scripts/sparkle-key.mjs not here' }, () => {
  const { pem, pk, seed } = throwawayKey();
  const config = configFor(pk, 'sparkle');
  const env = { TAURI_UPDATE_KEY_CONFIG: config.file };

  it('prints SUPublicEDKey from tauri.conf.json', () => {
    const r = run(SPARKLE_KEY, ['public'], env);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), pk.toString('base64'));
  });

  it('gives the seed for the matching key, from PEM text or a path', () => {
    const file = join(dir, 'sparkle.pem');
    writeFileSync(file, pem, { mode: 0o600 });
    for (const value of [pem, file]) {
      const r = run(SPARKLE_KEY, ['private', '--expect', pk.toString('base64')], { ...env, UPDATE_SIGNING_KEY: value });
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.stdout.trim(), seed.toString('base64'));
    }
  });

  it("refuses a key that doesn't match the app or tauri.conf.json, printing nothing", () => {
    const wrongExpect = run(SPARKLE_KEY, ['private', '--expect', throwawayKey().pk.toString('base64')], { ...env, UPDATE_SIGNING_KEY: pem });
    assert.equal(wrongExpect.status, 1);
    assert.equal(wrongExpect.stdout, '');
    const other = throwawayKey();
    const wrongKey = run(SPARKLE_KEY, ['private', '--expect', pk.toString('base64')], { ...env, UPDATE_SIGNING_KEY: other.pem });
    assert.equal(wrongKey.status, 1);
    assert.equal(wrongKey.stdout, '');
    const missing = run(SPARKLE_KEY, ['private', '--expect', pk.toString('base64')], env);
    assert.equal(missing.status, 1);
  });
});
