// Tests of the release helpers: release.sh in a throwaway repository, the store uploads with the stores faked, and the
// check of the desktop app's latest.json. Nothing here reaches a store or GitHub.
//   node --test scripts/release.test.mjs        (needs bash, git, jq, openssl and unzip)
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { checkedUpdaterJson, SYSTEMS } from "./updater-json.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "release-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const executable = (file, text) => {
  writeFileSync(file, text);
  chmodSync(file, 0o755);
};

describe("release.sh", () => {
  let n = 0;
  /** A repository with one server release behind it, `changes` under Unreleased, and a `cargo` that does `cargo`. */
  function repo(changes, cargo = "exit 0") {
    const root = join(dir, `repo${n++}`);
    mkdirSync(join(root, "scripts"), { recursive: true });
    mkdirSync(join(root, "web"));
    mkdirSync(join(root, "bin"));
    mkdirSync(join(root, "ios/whatsnew"), { recursive: true });
    for (const f of ["release.sh", "release-notes.sh"]) cpSync(join(here, f), join(root, "scripts", f));
    executable(join(root, "bin/cargo"), `#!/bin/sh\n${cargo}\n`);
    writeFileSync(join(root, "Cargo.toml"), '[workspace.package]\nversion = "1.0.0"\n');
    writeFileSync(join(root, "Cargo.lock"), "");
    writeFileSync(join(root, "web/package.json"), '{\n  "name": "web",\n  "version": "1.0.0"\n}\n');
    writeFileSync(join(root, "ios/VERSION"), "1.0.0\n");
    writeFileSync(join(root, "ios/whatsnew/en-US.txt"), "Bug fixes and performance improvements.\n");
    writeFileSync(join(root, "CHANGELOG.md"), `# Changelog\n\n## Unreleased\n\n${changes}\n## 1.0.0 (2026-01-01)\n\n**First.**\n`);
    const git = (...args) => {
      const r = spawnSync("git", args, { cwd: root, encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
      return r.stdout.trim();
    };
    git("init", "-q", "-b", "main");
    git("config", "user.name", "Test");
    git("config", "user.email", "test@example.invalid");
    git("add", "-A");
    git("commit", "-qm", "First");
    git("tag", "server-1.0.0");
    git("tag", "ios-1.0.0");
    const release = (...args) =>
      spawnSync("bash", ["scripts/release.sh", ...args], {
        cwd: root,
        encoding: "utf8",
        env: { ...process.env, PATH: `${join(root, "bin")}:${process.env.PATH}` },
      });
    return { root, git, release, read: (f) => readFileSync(join(root, f), "utf8") };
  }

  it("bumps, writes the changelog entry, commits once and tags that commit", () => {
    const r = repo("**A summary.**\n\n- One change\n");
    const out = r.release("server", "1.1.0");
    assert.equal(out.status, 0, out.stderr);
    assert.match(r.read("Cargo.toml"), /version = "1\.1\.0"/);
    assert.match(r.read("web/package.json"), /"version": "1\.1\.0"/);
    const log = r.read("CHANGELOG.md");
    assert.match(log, /## Unreleased\n\n## 1\.1\.0 \(\d{4}-\d\d-\d\d\)\n\n\*\*A summary\.\*\*\n\n- One change\n\n\[All changes\]\(.*server-1\.0\.0\.\.\.server-1\.1\.0\)\n\n## 1\.0\.0/);
    assert.equal(r.git("rev-parse", "server-1.1.0"), r.git("rev-parse", "HEAD"));
    assert.equal(r.git("rev-list", "--count", "HEAD"), "2");
    assert.equal(r.git("status", "--porcelain"), "");
  });

  it("takes a long Unreleased section", () => {
    const out = repo(`**A summary.**\n\n${"- A change that says what it does.\n".repeat(20_000)}`).release("server", "1.1.0");
    assert.equal(out.status, 0, `ended with ${out.status}: ${out.stderr}`);
  });

  it("puts everything back when a step fails, and leaves other changes alone", () => {
    const r = repo("**A summary.**\n", "echo no network >&2; exit 101");
    writeFileSync(join(r.root, "ios/VERSION"), "being edited\n");
    const before = r.git("rev-parse", "HEAD");
    const out = r.release("server", "1.1.0");
    assert.equal(out.status, 101);
    assert.match(out.stderr, /nothing was committed or tagged/);
    assert.equal(r.git("rev-parse", "HEAD"), before);
    assert.equal(r.git("status", "--porcelain"), "M ios/VERSION");
    assert.equal(r.git("tag", "--list", "server-1.1.0"), "");
  });

  it("puts everything back when the changelog can't be written after the commit", () => {
    const r = repo("**A summary.**\n");
    executable(join(r.root, "scripts/release-notes.sh"), "#!/bin/sh\nexit 7\n");
    r.git("commit", "-qam", "Broken notes");
    const before = r.git("rev-parse", "HEAD");
    assert.notEqual(r.release("server", "1.1.0").status, 0);
    assert.equal(r.git("rev-parse", "HEAD"), before);
    assert.equal(r.git("status", "--porcelain"), "");
    assert.equal(r.git("tag", "--list", "server-1.1.0"), "");
  });

  it("puts everything back when it is interrupted", () => {
    const r = repo("**A summary.**\n", 'kill -TERM "$PPID"; sleep 0.2; exit 0');
    const before = r.git("rev-parse", "HEAD");
    assert.notEqual(r.release("server", "1.1.0").status, 0);
    assert.equal(r.git("rev-parse", "HEAD"), before);
    assert.equal(r.git("status", "--porcelain"), "");
    assert.equal(r.git("tag", "--list", "server-1.1.0"), "");
  });

  it("refuses another branch, a version that isn't higher and an empty changelog", () => {
    const r = repo("**A summary.**\n");
    assert.match(r.release("server", "1.0.0").stderr, /must be higher/);
    r.git("switch", "-qc", "other");
    assert.match(r.release("server", "1.1.0").stderr, /switch to main/);
    assert.match(repo("").release("server", "1.1.0").stderr, /write this release's changes/);
  });

  it("releases an app with the standard fixes line twice", () => {
    const r = repo("");
    assert.equal(r.release("ios", "1.0.1").status, 0);
    assert.equal(r.git("rev-parse", "ios-1.0.1"), r.git("rev-parse", "HEAD"));
  });
});

// The extension's code comes partly from web/src, whose packages are found in web/node_modules. Only the check job
// installed them once, so main was green and the release would have failed at its tag.
describe("workflows", () => {
  for (const file of ["extension.yml", "desktop.yml"]) {
    it(`${file}: every job that builds the extension installs the web vault's packages first`, () => {
      const text = readFileSync(join(here, "../.github/workflows", file), "utf8");
      const jobs = text.slice(text.indexOf("\njobs:\n")).split(/^ {2}(?=[\w-]+:$)/m).slice(1);
      let builds = 0;
      for (const job of jobs) {
        const build = job.search(/pnpm (package|build:safari|build:firefox)\b/);
        if (build < 0) continue;
        builds++;
        const install = job.search(/cd web && pnpm install|pnpm install[^\n]*\n +working-directory: web\b/);
        assert.ok(install >= 0 && install < build, job.split("\n")[0]);
      }
      assert.equal(builds, 2);
    });
  }
});

describe("cws-publish.sh", () => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const account = JSON.stringify({
    client_email: "publisher@example.invalid",
    private_key: privateKey.export({ type: "pkcs8", format: "pem" }),
  });
  const work = join(dir, "cws");
  mkdirSync(work);
  writeFileSync(join(work, "extension.zip"), "");
  executable(join(work, "unzip"), `#!/bin/sh\necho '{"version":"2.0.0"}'\n`);
  // The store: `status.json` is its state, each call is written to `calls`; UPLOAD is the upload's answer.
  executable(
    join(work, "curl"),
    `#!/bin/sh
case "$*" in
  *oauth2.googleapis.com*) echo '{"access_token":"secret-token"}' ;;
  *:fetchStatus*) echo status >>"$WORK/calls"
    if [ -f "$WORK/fail-once" ] && [ "$(grep -c status "$WORK/calls")" = 2 ]; then exit 22; fi
    cat "$WORK/status.json" ;;
  *:cancelSubmission*) echo cancel >>"$WORK/calls"; echo '{}' ;;
  *:upload*) echo upload >>"$WORK/calls"; echo "{\\"uploadState\\":\\"$UPLOAD\\"}" ;;
  *:publish*) echo publish >>"$WORK/calls"; echo '{"state":"PENDING_REVIEW"}' ;;
  *) exit 99 ;;
esac
`,
  );
  const revision = (version, state) => ({ state, distributionChannels: [{ crxVersion: version }] });
  function publish(status, { upload = "SUCCEEDED", env = {}, failOnce = false } = {}) {
    writeFileSync(join(work, "calls"), "");
    writeFileSync(join(work, "status.json"), JSON.stringify(status));
    rmSync(join(work, "fail-once"), { force: true });
    if (failOnce) writeFileSync(join(work, "fail-once"), "");
    const r = spawnSync("bash", [join(here, "cws-publish.sh"), join(work, "extension.zip")], {
      encoding: "utf8",
      env: {
        PATH: `${work}:${process.env.PATH}`,
        WORK: work,
        UPLOAD: upload,
        CWS_POLL_SECONDS: "0",
        CWS_SERVICE_ACCOUNT_JSON: account,
        CWS_PUBLISHER_ID: "p",
        CWS_ITEM_ID: "i",
        ...env,
      },
    });
    const calls = readFileSync(join(work, "calls"), "utf8").trim().split("\n");
    return { ...r, calls: calls.filter((c) => c !== "status") };
  }

  it("uploads and submits a new version", () => {
    const r = publish({ publishedItemRevisionStatus: revision("1.0.0", "PUBLISHED") });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.calls, ["upload", "publish"]);
  });

  it("replaces an older version that waits for review", () => {
    const r = publish({ submittedItemRevisionStatus: revision("1.9.0", "PENDING_REVIEW") });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.calls, ["cancel", "upload", "publish"]);
  });

  it("run again, leaves the same version alone when it is live or waiting for review", () => {
    for (const status of [
      { publishedItemRevisionStatus: revision("2.0.0", "PUBLISHED") },
      { publishedItemRevisionStatus: revision("1.0.0", "PUBLISHED"), submittedItemRevisionStatus: revision("2.0.0", "PENDING_REVIEW") },
    ]) {
      const r = publish(status);
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(r.calls, []);
    }
  });

  it("sends a rejected version again", () => {
    assert.deepEqual(publish({ submittedItemRevisionStatus: revision("2.0.0", "REJECTED") }).calls, ["upload", "publish"]);
  });

  it("waits for a slow upload, also when one question fails, and never submits a failed one", () => {
    const slow = publish({ lastAsyncUploadState: "SUCCEEDED" }, { upload: "IN_PROGRESS", failOnce: true });
    assert.equal(slow.status, 0, slow.stderr);
    assert.deepEqual(slow.calls, ["upload", "publish"]);
    const failed = publish({}, { upload: "FAILED" });
    assert.notEqual(failed.status, 0);
    assert.deepEqual(failed.calls, ["upload"]);
  });

  it("shows the access token only to GitHub's log mask", () => {
    assert.ok(!publish({}).stdout.includes("secret-token"));
    assert.match(publish({}, { env: { GITHUB_ACTIONS: "true" } }).stdout, /^::add-mask::secret-token$/m);
  });
});

describe("amo-check.mjs --has", () => {
  it("tells an uploaded version from a new one, and no answer from both", async () => {
    const paths = [];
    const server = createServer((req, res) => {
      paths.push(req.url);
      res.statusCode = req.url.includes("/v1.0.") ? 200 : req.url.includes("/v2.0.0/") ? 404 : 503;
      res.end(JSON.stringify({ source: req.url.includes("/v1.0.1/") ? null : "https://example.invalid/source.zip" }));
    });
    await new Promise((done) => server.listen(0, "127.0.0.1", done));
    const has = (version) =>
      new Promise((done) => {
        const env = { ...process.env, AMO_JWT_ISSUER: "i", AMO_JWT_SECRET: "s", AMO_API: `http://127.0.0.1:${server.address().port}` };
        spawn(process.execPath, [join(here, "amo-check.mjs"), "--has", version], { env, stdio: "ignore" }).on("exit", done);
      });
    try {
      assert.equal(await has("1.0.0"), 0);
      assert.equal(await has("2.0.0"), 3);
      assert.equal(await has("1.0.1"), 1, "a version whose source archive never arrived isn't done");
      assert.equal(await has("3.0.0"), 1);
    } finally {
      server.close();
    }
    assert.match(paths[0], /^\/addons\/addon\/[^/]+\/versions\/v1\.0\.0\/$/);
  });
});

describe("updater-json.mjs", () => {
  const api = (id) => `https://api.github.com/repos/o/r/releases/assets/${id}`;
  const assets = [
    { name: "App_1.0.0_x64-setup.exe", apiUrl: api(1) },
    { name: "App_1.0.0_amd64.AppImage", apiUrl: api(2) },
    { name: "App_1.0.0_universal.app.tar.gz", apiUrl: api(3) },
  ];
  const latest = () => ({
    version: "1.0.0",
    notes: "n",
    platforms: Object.fromEntries(SYSTEMS.map((s, i) => [s, { signature: `sig${i}`, url: api(Math.min(i + 1, 3)) }])),
  });

  it("turns API links into release links, keeps the rest, and changes nothing the second time", () => {
    const once = checkedUpdaterJson(latest(), assets, "o/r", "v1.0.0");
    assert.equal(once.platforms["darwin-x86_64"].url, "https://github.com/o/r/releases/download/v1.0.0/App_1.0.0_universal.app.tar.gz");
    assert.equal(once.platforms["darwin-x86_64"].signature, "sig3");
    assert.equal(once.notes, "n");
    assert.deepEqual(checkedUpdaterJson(once, assets, "o/r", "v1.0.0"), once);
  });

  it("refuses another version, a missing system, a missing signature and a file that isn't there", () => {
    const check = (change) => () => {
      const l = latest();
      change(l);
      return checkedUpdaterJson(l, assets, "o/r", "v1.0.0");
    };
    assert.throws(check((l) => (l.version = "0.9.0")), /version 0\.9\.0/);
    assert.throws(check((l) => delete l.platforms["linux-x86_64"]), /lacks linux-x86_64/);
    assert.throws(check((l) => (l.platforms["windows-x86_64"].signature = "")), /no signature/);
    assert.throws(check((l) => (l.platforms["windows-x86_64"].url = "https://example.com/x.exe")), /isn't on the release/);
  });

  it("leaves the file as it was when it refuses", () => {
    const file = join(dir, "latest.json");
    const text = JSON.stringify({ ...latest(), version: "0.9.0" });
    writeFileSync(file, text);
    writeFileSync(join(dir, "assets.json"), JSON.stringify({ assets }));
    const r = spawnSync(process.execPath, [join(here, "updater-json.mjs"), file, join(dir, "assets.json"), "o/r", "v1.0.0"]);
    assert.equal(r.status, 1);
    assert.equal(readFileSync(file, "utf8"), text);
  });
});
