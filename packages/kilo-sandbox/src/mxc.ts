import { randomUUID } from "node:crypto"
import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs"
import os from "node:os"
import path from "node:path"
import { Effect, PlatformError } from "effect"
import type { Backend, Launch, Support } from "./backend"
import type { Profile } from "./profile"
import type { ProxyRuntime } from "./proxy"

// Windows backend built on Microsoft Execution Containers (MXC, https://github.com/microsoft/mxc).
// Every launch becomes a one-shot ProcessContainer request written to a temporary JSON file and run
// as `wxc-exec.exe --config <file>`. A file avoids the Windows command-line and environment size
// limits that a full request (environment + read-only paths) easily exceeds.

// Schema version accepted by the wxc-exec.exe shipped with @microsoft/mxc-sdk 0.8 (0.6 - 0.9).
const version = "0.9.0"

const name = "wxc-exec.exe"
const arch = process.arch === "arm64" ? "arm64" : "x64"

// Tool directories that sandboxed commands usually need to read (mirrors the MXC SDK tool policy).
const tools = [
  "PYTHONPATH",
  "PYTHONHOME",
  "PSModulePath",
  "GOPATH",
  "GOROOT",
  "CARGO_HOME",
  "RUSTUP_HOME",
  "JAVA_HOME",
  "NVM_HOME",
  "NVM_SYMLINK",
  "NODE_PATH",
  "DOTNET_ROOT",
  "CONDA_PREFIX",
  "VIRTUAL_ENV",
  "PYENV_ROOT",
]

// Process creation inside the container fails (ERROR_ENVVAR_NOT_FOUND) when an explicit
// environment lacks these, so they are always copied from the host.
const system = ["SystemRoot", "SystemDrive", "windir", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ComSpec", "PATHEXT"]

function base() {
  return Object.fromEntries(system.flatMap((key) => (process.env[key] ? [[key, process.env[key]]] : [])))
}

// MSYS2/Cygwin programs (Git Bash) need global named objects that an AppContainer cannot create.
const msys = /[\\/](usr[\\/])?bin[\\/](ba)?sh(\.exe)?$/i

function dir(value: string) {
  try {
    return statSync(value).isDirectory()
  } catch {
    return false
  }
}

function lookup(env: NodeJS.ProcessEnv = process.env) {
  const explicit = env["KILO_MXC_EXEC"]
  if (explicit) return existsSync(explicit) ? explicit : undefined
  const bin = env["MXC_BIN_DIR"]
  const candidates = [
    ...(bin ? [path.join(bin, arch, name), path.join(bin, name)] : []),
    ...(env["PATH"] ?? env["Path"] ?? "").split(path.delimiter).map((value) => path.join(value, name)),
  ]
  return candidates.find((value) => existsSync(value))
}

/** Quote one argument following the CommandLineToArgvW / MSVCRT rules. */
export function quote(arg: string) {
  if (arg !== "" && !/[\s"]/.test(arg)) return arg
  const escaped = arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1")
  return `"${escaped}"`
}

function line(launch: Launch) {
  if (!launch.shell) return [launch.command, ...launch.args].map(quote).join(" ")
  const script = [launch.command, ...launch.args].join(" ")
  if (typeof launch.shell === "string" && !/cmd(\.exe)?$/i.test(launch.shell)) {
    return [launch.shell, "-c", script].map(quote).join(" ")
  }
  const shell = typeof launch.shell === "string" ? launch.shell : (process.env["ComSpec"] ?? "cmd.exe")
  return `${quote(shell)} /d /s /c "${script}"`
}

function unique(values: readonly string[]) {
  const seen = new Set<string>()
  return values.filter((value) => {
    const id = path.resolve(value).toLowerCase()
    if (seen.has(id)) return false
    seen.add(id)
    return true
  })
}

function inside(value: string, roots: readonly string[]) {
  return roots.some((root) => {
    const rel = path.relative(root, value)
    return !rel.startsWith("..") && !path.isAbsolute(rel)
  })
}

function readable(launch: Launch, write: readonly string[]) {
  const env = launch.environment ?? {}
  const windows = (env["SystemRoot"] ?? env["windir"] ?? "C:\\Windows").toLowerCase()
  const listed = (env["PATH"] ?? env["Path"] ?? "").split(";")
  const extra = tools.flatMap((key) => (env[key] ?? "").split(";"))
  // The program, any script passed by path, and the working directory must be readable for the
  // process to start (e.g. bun running the filesystem mutation worker from the CLI's cwd).
  const program = [launch.command, ...launch.args]
    .filter((value) => path.isAbsolute(value) && existsSync(value))
    .map((value) => (dir(value) ? value : path.dirname(value)))
  const cwd = launch.cwd ? [launch.cwd] : []
  return unique([os.homedir(), ...listed, ...extra, ...program, ...cwd].filter((value) => value.trim() !== "")).filter(
    (value) => {
      // The Windows directory is readable by AppContainers already. Paths inside writable roots must not
      // be listed: the more specific read-only rule would take their write access away.
      return !path.resolve(value).toLowerCase().startsWith(windows) && !inside(value, write) && dir(value)
    },
  )
}

export function request(profile: Profile, launch: Launch, proxy?: ProxyRuntime) {
  const env = launch.environment ?? {}
  // MXC rejects the whole request (path not found) when a listed path does not exist.
  const write = unique(profile.filesystem.allowWrite.map((rule) => rule.path)).filter(existsSync)
  const denied = unique(profile.filesystem.denyWrite.map((rule) => rule.path)).filter(existsSync)
  // MXC has no name-based rules; keep each writable root's .git readable (git status, log, diff) but
  // not writable. Mutating git commands are escalated out of the sandbox instead.
  const git = write.map((value) => path.join(value, ".git")).filter(dir)
  const network =
    profile.network.mode === "allow" ? { egress: { default: "allow" } } : { egress: { default: "deny" } }
  return {
    version,
    containment: "processcontainer",
    lifecycle: { destroyOnExit: true },
    // PowerShell and node need win32k (user32) to start; without it they die with STATUS_DLL_INIT_FAILED.
    ui: { disable: false },
    process: {
      commandLine: line(launch),
      ...(launch.cwd ? { cwd: launch.cwd } : {}),
      env: Object.entries({ ...base(), ...env })
        .filter((entry): entry is [string, string] => entry[1] !== undefined)
        .map(([key, value]) => `${key}=${value}`),
    },
    filesystem: {
      readwritePaths: write,
      readonlyPaths: [...readable(launch, write), ...git],
      deniedPaths: denied,
    },
    network,
    ...(profile.network.mode === "proxy" && proxy ? { runtimeConfig: { networkProxy: proxy.url } } : {}),
  }
}

export function generate(launch: Launch, file: string, exec = lookup()): Launch {
  return {
    command: exec ?? name,
    args: ["--config", file],
    cwd: launch.cwd,
    // The executor does not pass its own environment on (the request carries it), so reusing the
    // sandbox environment here leaks nothing extra and keeps callers that inspect it working.
    environment: { ...base(), ...launch.environment },
    shell: false,
  }
}

function prepare(profile: Profile, launch: Launch, proxy?: ProxyRuntime) {
  if (typeof launch.shell === "string" && msys.test(launch.shell)) {
    return Effect.fail(
      PlatformError.systemError({
        _tag: "PermissionDenied",
        module: "Sandbox",
        method: "prepare",
        pathOrDescriptor: launch.shell,
        description:
          'Git Bash cannot run inside the Windows (MXC) sandbox. Use PowerShell as the shell ("shell": "powershell" in kilo.json) or run the command with escalate: true.',
      }),
    )
  }
  const dir = path.join(profile.filesystem.temporaryDirectory ?? os.tmpdir(), "mxc")
  // The request file lives as long as the spawned process: the scope closes when the process is released.
  return Effect.acquireRelease(
    Effect.sync(() => {
      mkdirSync(dir, { recursive: true })
      const file = path.join(dir, `${randomUUID()}.json`)
      writeFileSync(file, JSON.stringify(request(profile, launch, proxy)))
      return file
    }),
    (file) => Effect.sync(() => rmSync(file, { force: true })),
  ).pipe(Effect.map((file) => generate(launch, file)))
}

function support(): Support {
  if (process.platform !== "win32") return { available: false, reason: "MXC is only available on Windows" }
  if (lookup()) return { available: true }
  return {
    available: false,
    reason: `${name} was not found. Install the MXC runtime (npm i -g @microsoft/mxc-sdk) and set MXC_BIN_DIR to its bin directory, add ${name} to PATH, or set KILO_MXC_EXEC.`,
  }
}

export const mxc: Backend = {
  support,
  prepare,
}
