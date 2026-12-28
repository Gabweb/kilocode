import { describe, expect, test } from "bun:test"
import { spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { Effect } from "effect"
import { generate, mxc, quote, request } from "../src/mxc"
import type { Profile } from "../src/profile"

const root = mkdtempSync(path.join(os.tmpdir(), "kilo-mxc-"))
mkdirSync(path.join(root, ".git"))
const config = mkdtempSync(path.join(os.tmpdir(), "kilo-mxc-config-"))

function profile(mode: Profile["network"]["mode"] = "deny"): Profile {
  return {
    filesystem: {
      allowWrite: [{ path: root, kind: "subtree" }],
      denyWrite: [
        { path: config, kind: "subtree" },
        { path: path.join(root, "missing"), kind: "subtree" },
      ],
      denyNames: [".git"],
    },
    network: { mode, allowedHosts: mode === "proxy" ? ["example.com:443"] : [] },
    environment: { deny: [], set: {} },
  }
}

describe("mxc quote", () => {
  test("follows CommandLineToArgvW rules", () => {
    expect(quote("plain")).toBe("plain")
    expect(quote("")).toBe('""')
    expect(quote("two words")).toBe('"two words"')
    expect(quote('say "hi"')).toBe('"say \\"hi\\""')
    expect(quote("C:\\dir with space\\")).toBe('"C:\\dir with space\\\\"')
  })
})

describe("mxc request", () => {
  test("maps the profile to a one-shot ProcessContainer request", () => {
    const value = request(profile(), {
      command: "git status && echo done",
      args: [],
      cwd: root,
      shell: true,
      environment: { FOO: "bar", SKIP: undefined },
    })
    expect(value.version).toBe("0.9.0")
    expect(value.containment).toBe("processcontainer")
    expect(value.ui).toEqual({ disable: false })
    expect(value.process.commandLine).toEndWith(' /d /s /c "git status && echo done"')
    expect(value.process.cwd).toBe(root)
    expect(value.process.env).toContain("FOO=bar")
    expect(value.process.env.some((entry) => entry.startsWith("SKIP="))).toBe(false)
    expect(value.filesystem.readwritePaths).toEqual([root])
    expect(value.filesystem.readonlyPaths).toContain(path.join(root, ".git"))
    // Missing paths are dropped: MXC rejects requests that list them.
    expect(value.filesystem.deniedPaths).toEqual([config])
    expect(value.network).toEqual({ egress: { default: "deny" } })
    expect(value).not.toHaveProperty("runtimeConfig")
  })

  test("quotes posix shell scripts as a single -c argument", () => {
    const value = request(profile(), { command: 'echo "a b"', args: [], shell: "C:\\tools\\sh.exe" })
    expect(value.process.commandLine).toBe('C:\\tools\\sh.exe -c "echo \\"a b\\""')
  })

  test("runs powershell argv launches without a wrapper shell", () => {
    const value = request(profile("allow"), { command: "pwsh.exe", args: ["-Command", "Get-Date"] })
    expect(value.process.commandLine).toBe("pwsh.exe -Command Get-Date")
    expect(value.network).toEqual({ egress: { default: "allow" } })
  })

  test("routes proxy mode through the runtime proxy", () => {
    const proxy = { url: "http://kilo:t@127.0.0.1:9000", token: "t", allowedHosts: ["example.com:443"] }
    const value = request(profile("proxy"), { command: "curl", args: ["https://example.com"] }, proxy)
    expect(value.network).toEqual({ egress: { default: "deny" } })
    expect(value.runtimeConfig).toEqual({ networkProxy: proxy.url })
  })
})

describe("mxc launch", () => {
  test("hands the request file to wxc-exec", () => {
    const launch = generate({ command: "echo hi", args: [], cwd: root, shell: true }, "C:\\tmp\\req.json", "C:\\mxc\\wxc-exec.exe")
    expect(launch.command).toBe("C:\\mxc\\wxc-exec.exe")
    expect(launch.args).toEqual(["--config", "C:\\tmp\\req.json"])
    expect(launch.cwd).toBe(root)
    expect(launch.shell).toBe(false)
  })

  test("refuses Git Bash, which cannot start inside an AppContainer", async () => {
    const exit = await Effect.runPromiseExit(
      Effect.scoped(mxc.prepare(profile(), { command: "ls", args: [], shell: "C:\\Program Files\\Git\\bin\\bash.exe" })),
    )
    expect(exit._tag).toBe("Failure")
  })
})

// Runs a real ProcessContainer when the MXC runtime is installed (Windows only).
describe.skipIf(!mxc.support().available)("mxc runtime", () => {
  test("runs inside the workspace and blocks writes outside of it", async () => {
    const outside = mkdtempSync(path.join(os.tmpdir(), "kilo-mxc-outside-"))
    const script = `echo hi& echo x> inside.txt& echo x> "${path.join(outside, "f.txt")}"& exit 7`
    const launch = { command: script, args: [], cwd: root, shell: true, environment: { ...process.env } }
    const result = await Effect.runPromise(
      Effect.scoped(
        Effect.map(mxc.prepare(profile(), launch), (next) =>
          spawnSync(next.command, [...next.args], { cwd: next.cwd, env: next.environment, encoding: "utf8" }),
        ),
      ),
    )
    expect(result.stdout).toContain("hi")
    expect(result.status).toBe(7)
    expect(existsSync(path.join(root, "inside.txt"))).toBe(true)
    expect(existsSync(path.join(outside, "f.txt"))).toBe(false)
  }, 30000)
})
