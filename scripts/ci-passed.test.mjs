// Tests scripts/ci-passed.sh, where a wrong "success" would merge untested code, and that its workflow listens to every
// workflow of a pull request. Needs bash and jq; GitHub's answers are faked. Run: node --test scripts/ci-passed.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const work = mkdtempSync(join(tmpdir(), "ci-passed-"));
after(() => rmSync(work, { recursive: true, force: true }));

// The fake gh: answers with runs-1.json, then runs-2.json and so on (the last one again and again); writes the status down.
writeFileSync(
  join(work, "gh"),
  `#!/usr/bin/env bash
case "$*" in
  "api repos/o/r/actions/runs?head_sha=$COMMIT&event=pull_request&per_page=100 --jq "*)
    n=$(($(cat "$WORK/asked" 2>/dev/null || echo 0) + 1)); echo $n >"$WORK/asked"
    while [ ! -f "$WORK/runs-$n.json" ]; do n=$((n - 1)); [ $n -gt 0 ] || exit 1; done
    jq "$4" "$WORK/runs-$n.json" ;;
  "api --method POST repos/o/r/statuses/$COMMIT "*) printf '%s\\n' "$@" >"$WORK/status" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
`,
  { mode: 0o755 },
);

const COMMIT = "a".repeat(40);
const run = (id, file, status, conclusion = null, run_number = id) => ({
  id, run_number, status, conclusion, name: file, path: `.github/workflows/${file}.yml`,
});
const passed = (id, file) => run(id, file, "completed", "success");

/** What the script writes for these answers of GitHub; run 1 is the one that just ended. */
function ask(...answers) {
  for (const f of readdirSync(work)) if (f !== "gh") rmSync(join(work, f));
  answers.forEach((runs, i) => writeFileSync(join(work, `runs-${i + 1}.json`), JSON.stringify({ workflow_runs: runs })));
  const r = spawnSync("bash", [join(here, "ci-passed.sh"), COMMIT, "1"], {
    encoding: "utf8",
    env: { PATH: `${work}:${process.env.PATH}`, WORK: work, COMMIT, WAIT: "0", GITHUB_REPOSITORY: "o/r", GITHUB_RUN_ID: "9" },
  });
  const file = join(work, "status");
  const sent = existsSync(file) ? readFileSync(file, "utf8") : "";
  if (sent) assert.match(sent, /^context=CI passed$/m);
  return { code: r.status, state: /^state=(.*)$/m.exec(sent)?.[1], text: /^description=(.*)$/m.exec(sent)?.[1] };
}

describe("ci-passed.sh", () => {
  it("a change of only texts: the repository checks are enough", () => {
    assert.equal(ask([passed(1, "checks")]).state, "success");
  });
  it("waits for a product that is queued or running", () => {
    for (const status of ["queued", "in_progress", "waiting"]) {
      const r = ask([passed(1, "checks"), run(2, "desktop", status)]);
      assert.deepEqual([r.state, r.text], ["pending", "Still running: desktop"]);
    }
  });
  it("all passed or skipped", () => {
    assert.equal(ask([passed(1, "checks"), passed(2, "desktop"), run(3, "nightly", "completed", "skipped")]).state, "success");
  });
  it("whatever else a run ends with is no pass, also while others still run", () => {
    for (const end of ["failure", "cancelled", "timed_out", "startup_failure", "action_required", "stale"]) {
      const r = ask([passed(1, "checks"), run(2, "ios", "completed", end), run(3, "server", "queued")]);
      assert.deepEqual([r.state, r.text], ["failure", "Did not pass: ios"], end);
    }
  });
  it("only the newest run of a workflow counts", () => {
    const old = run(1, "desktop", "completed", "cancelled", 10);
    assert.equal(ask([old, run(2, "desktop", "completed", "success", 11), passed(3, "checks")]).state, "success");
    assert.equal(ask([old, run(2, "desktop", "completed", "success", 9), passed(3, "checks")]).state, "failure");
  });
  it("without the repository checks there is no yes", () => {
    assert.equal(ask([passed(1, "desktop")]).state, "pending");
  });
  it("asks again while the list is behind, and writes nothing if it stays so or GitHub doesn't answer", () => {
    assert.equal(ask([run(1, "checks", "in_progress")], [], [passed(1, "checks")]).state, "success");
    for (const answers of [[[run(1, "checks", "in_progress")]], [[]], []]) {
      const r = ask(...answers);
      assert.deepEqual([r.code, r.state], [1, undefined]);
    }
  });
});

describe("ci-passed.yml", () => {
  const folder = join(here, "../.github/workflows");
  const files = readdirSync(folder).map((f) => ({ f, text: readFileSync(join(folder, f), "utf8") }));
  const name = (text) => /^name: (.+)$/m.exec(text)[1];

  it("listens to every workflow that starts on a pull request", () => {
    const list = /workflows:\n((?: {6}- .+\n)+)/.exec(files.find((x) => x.f === "ci-passed.yml").text)[1];
    const heard = [...list.matchAll(/- (.+)/g)].map((m) => m[1]).sort();
    assert.deepEqual(heard, files.filter((x) => /^ {2}pull_request:/m.test(x.text)).map((x) => name(x.text)).sort());
  });
  it("checks.yml starts on every pull request", () => {
    const on = /^ {2}pull_request:\n((?: {4}.*\n| *#.*\n)*)/m.exec(files.find((x) => x.f === "checks.yml").text)[1];
    assert.equal(on.replace(/^ *#.*\n/gm, ""), "    branches: [main]\n");
  });
});
