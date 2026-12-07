import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * deploy/deploy.sh, run against a throwaway git repo with fake `docker` and `sleep` commands on PATH.
 * The fake docker reads the checked-out `version` file, so a test can make one commit's build,
 * start or health check fail. Its `compose logs` prints a database URL, which must never reach the
 * output: on the real VM that output is the public GitHub Actions log (review 8, R-340, R-341).
 */
const SCRIPT = path.resolve("deploy/deploy.sh");

const FAKE_DOCKER = `#!/usr/bin/env bash
v=$(cat version)
echo "$v $*" >> "$DOCKER_LOG"
has() { [[ " $1 " == *" $v "* ]]; }
case "$1 $2" in
  "compose build") has "$FAIL_BUILD" && { echo "build broke" >&2; exit 1; } ;;
  "compose up") has "$FAIL_UP" && { echo "port in use" >&2; exit 1; } ;;
  "compose ps") echo cid ;;
  "compose logs") echo "connecting to postgresql://u:SECRET@db.example/app" ;;
  "inspect "*) if has "$UNHEALTHY"; then echo unhealthy; else echo healthy; fi ;;
esac
exit 0
`;

let dir: string;
let prev: string;

function git(...args: string[]): string {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args], { cwd: dir, encoding: "utf8" }).trim();
}

function commit(version: string): string {
  fs.writeFileSync(path.join(dir, "version"), version);
  git("add", "version");
  git("commit", "-qm", version);
  return git("rev-parse", "HEAD");
}

function deploy(env: { FAIL_BUILD?: string; FAIL_UP?: string; UNHEALTHY?: string; PREV?: string | null }) {
  const r = spawnSync("bash", [path.join(dir, "deploy", "deploy.sh")], {
    cwd: dir,
    encoding: "utf8",
    env: {
      PATH: `${path.join(dir, "bin")}:${process.env.PATH}`,
      HOME: dir,
      DOCKER_LOG: path.join(dir, "docker.log"),
      FAIL_BUILD: env.FAIL_BUILD ?? "",
      FAIL_UP: env.FAIL_UP ?? "",
      UNHEALTHY: env.UNHEALTHY ?? "",
      ...(env.PREV === null ? {} : { PLZBOT_PREV_COMMIT: env.PREV ?? prev }),
    },
  });
  const dockerLog = fs.existsSync(path.join(dir, "docker.log")) ? fs.readFileSync(path.join(dir, "docker.log"), "utf8") : "";
  return { status: r.status, out: r.stdout + r.stderr, dockerLog, head: fs.readFileSync(path.join(dir, "version"), "utf8") };
}

describe("deploy/deploy.sh", () => {
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "plzbot-deploy-"));
    git("init", "-q");
    // The script itself stays untracked, so `git reset --hard` never rewrites it while it runs.
    fs.mkdirSync(path.join(dir, "deploy"));
    fs.copyFileSync(SCRIPT, path.join(dir, "deploy", "deploy.sh"));
    fs.mkdirSync(path.join(dir, "bin"));
    fs.writeFileSync(path.join(dir, "bin", "docker"), FAKE_DOCKER, { mode: 0o755 });
    fs.writeFileSync(path.join(dir, "bin", "sleep"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    prev = commit("old");
    commit("new");
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  it("deploys a healthy version and keeps it", () => {
    const r = deploy({});
    expect(r.status).toBe(0);
    expect(r.out).toContain(": healthy");
    expect(r.head).toBe("new");
    expect(r.dockerLog).not.toContain("old");
  });

  for (const [name, env] of [
    ["the build fails", { FAIL_BUILD: "new" }],
    ["docker compose up -d fails", { FAIL_UP: "new" }],
    ["the new version is not healthy", { UNHEALTHY: "new" }],
  ] as const) {
    it(`rolls back to the previous commit when ${name}, and prints no app logs`, () => {
      const r = deploy(env);
      expect(r.status).toBe(1);
      expect(r.head).toBe("old");
      expect(r.dockerLog).toContain("old compose build plzbot");
      expect(r.dockerLog).toContain("old compose up -d");
      expect(r.out).toContain("rolled back: healthy");
      expect(r.out).toContain("Read them on the VM");
      expect(r.dockerLog).not.toContain("compose logs");
      expect(r.out).not.toContain("SECRET");
    });
  }

  it("says so when the rollback fails too", () => {
    const r = deploy({ UNHEALTHY: "new", FAIL_BUILD: "old" });
    expect(r.status).toBe(1);
    expect(r.head).toBe("old");
    expect(r.out).toContain("the rollback is not healthy either");
  });

  it("fails without rolling back when there is no previous commit", () => {
    const r = deploy({ FAIL_UP: "new", PREV: null });
    expect(r.status).toBe(1);
    expect(r.head).toBe("new");
    expect(r.out).toContain("no previous commit");
  });
});
