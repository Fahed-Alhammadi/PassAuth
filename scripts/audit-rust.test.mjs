// scripts/audit-rust.sh with a made-up cargo: node --test scripts/audit-rust.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";

const INDEX = "    Updating crates.io index";
const SCAN = "    Scanning Cargo.lock for vulnerabilities (543 crate dependencies)";

function audit(lines, end = "exit 0", limit = "20") {
  const bin = mkdtempSync(join(tmpdir(), "audit-"));
  try {
    writeFileSync(join(bin, "out"), lines.join("\n") + "\n");
    writeFileSync(join(bin, "cargo"), `#!/bin/sh\n[ "$1 $4" = "audit --file" ] || exit 64\ncat "${bin}/out" >&2\n${end}\n`);
    chmodSync(join(bin, "cargo"), 0o755);
    const env = { ...process.env, PATH: bin + delimiter + process.env.PATH, AUDIT_TIMEOUT: limit };
    return spawnSync("scripts/audit-rust.sh", ["--file", "Cargo.lock"], { env, encoding: "utf8" }).status;
  } finally {
    rmSync(bin, { recursive: true });
  }
}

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
