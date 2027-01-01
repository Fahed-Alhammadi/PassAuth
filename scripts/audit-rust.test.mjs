// scripts/audit-rust.sh with a made-up cargo: node --test scripts/audit-rust.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";

const INDEX = "    Updating crates.io index";
const SCAN = "    Scanning Cargo.lock for vulnerabilities (543 crate dependencies)";

function run(lines, end = "exit 0", limit = "20") {
  const bin = mkdtempSync(join(tmpdir(), "audit-"));
  try {
    writeFileSync(join(bin, "out"), lines.join("\n") + "\n");
    writeFileSync(join(bin, "result"), "");
    writeFileSync(join(bin, "cargo"), `#!/bin/sh\n[ "$1 $4" = "audit --file" ] || exit 64\ncat "${bin}/out" >&2\n${end}\n`);
    chmodSync(join(bin, "cargo"), 0o755);
    const env = { ...process.env, PATH: bin + delimiter + process.env.PATH, AUDIT_TIMEOUT: limit, GITHUB_OUTPUT: join(bin, "result") };
    const { status, stdout } = spawnSync("scripts/audit-rust.sh", ["--file", "Cargo.lock"], { env, encoding: "utf8" });
    return { status, stdout, result: readFileSync(join(bin, "result"), "utf8") };
  } finally {
    rmSync(bin, { recursive: true });
  }
}

const audit = (...args) => run(...args).status;
const warning = (name, version, kind) => `Crate:     ${name}\nVersion:   ${version}\nWarning:   ${kind}\n`;

const linux = { skip: process.platform === "darwin" && "a Mac has no timeout command" };

test("green when the index was read and nothing was found", linux, () => assert.equal(audit([INDEX, SCAN]), 0));
test("a vulnerability stays red", linux, () => assert.equal(audit([INDEX, SCAN], "exit 1"), 1));
test("red when the index couldn't be updated, opened or asked", linux, () => {
  assert.equal(audit([INDEX, "warning: couldn't update crates.io index: registry", SCAN]), 1);
  assert.equal(audit(["warning: couldn't open crates.io index: registry", SCAN]), 1);
  assert.equal(audit([INDEX, SCAN, "warning: couldn't check if the package is yanked"]), 1);
});
test("red when nothing says that the index was read", linux, () => assert.equal(audit([SCAN]), 1));
test("red when it takes too long", linux, () => assert.equal(audit([INDEX], "exec sleep 5", "1"), 1));
test("a withdrawn version is a warning on the run, which stays green", linux, () => {
  const lines = [INDEX, SCAN, warning("old-one", "1.0.0", "unmaintained"), warning("field-offset", "0.3.6", "yanked"), warning("other", "2.1.0", "yanked")];
  const { status, stdout, result } = run(lines);
  assert.equal(status, 0);
  assert.match(stdout, /^::warning title=Withdrawn library version::field-offset 0\.3\.6, other 2\.1\.0:/m);
  assert.equal(result, "withdrawn=field-offset 0.3.6, other 2.1.0\n");
});
test("nothing withdrawn: no warning", linux, () => {
  const { stdout, result } = run([INDEX, SCAN, warning("old-one", "1.0.0", "unmaintained")]);
  assert.doesNotMatch(stdout, /::warning/);
  assert.equal(result, "");
});
test("only a vulnerability is reported as one, not a failed download", linux, () => {
  const found = [INDEX, SCAN, "error: 1 vulnerability found!"];
  assert.deepEqual([run(found, "exit 1").status, run(found, "exit 1").result], [1, "vulnerable=true\n"]);
  const failed = run(["error: couldn't fetch advisory database: git operation failed"], "exit 1");
  assert.deepEqual([failed.status, failed.result], [1, ""]);
  assert.equal(run([INDEX], "exec sleep 5", "1").result, "");
});
