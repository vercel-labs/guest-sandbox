import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";

const require = createRequire(import.meta.url);

export const PLATFORM_PACKAGES = Object.freeze({
  "darwin-arm64": {
    pkg: "@guest-sandbox/darwin-arm64",
    ext: "",
  },
  "linux-x64": {
    pkg: "@guest-sandbox/linux-x64",
    ext: "",
  },
  "linux-arm64": {
    pkg: "@guest-sandbox/linux-arm64",
    ext: "",
  },
  "win32-x64": {
    pkg: "@guest-sandbox/win32-x64",
    ext: ".exe",
  },
});

const SUPPORTED_BINARIES = new Set(["guest-sandbox", "guest-sandbox-daemon"]);

/**
 * Resolve the platform-specific native binary path installed via optionalDependencies.
 *
 * @param {"guest-sandbox" | "guest-sandbox-daemon"} binaryName
 * @param {{ platform?: NodeJS.Platform; arch?: string; resolve?: (specifier: string) => string }} [options]
 * @returns {string}
 */
export function resolveBinary(binaryName, options = {}) {
  if (!SUPPORTED_BINARIES.has(binaryName)) {
    throw new Error(`Unsupported guest-sandbox binary: ${binaryName}`);
  }
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const key = `${platform}-${arch}`;
  const entry = PLATFORM_PACKAGES[key];
  if (!entry) {
    const supported = Object.keys(PLATFORM_PACKAGES).join(", ");
    throw new Error(
      `Unsupported platform ${key} for ${binaryName}. Supported targets: ${supported}.`,
    );
  }
  const specifier = `${entry.pkg}/bin/${binaryName}${entry.ext}`;
  const resolveFn = options.resolve ?? require.resolve;
  try {
    return resolveFn(specifier);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Failed to locate ${specifier}. Make sure optionalDependencies were installed (without --no-optional) for ${key}: ${message}`,
    );
  }
}

/**
 * Execute a native guest-sandbox binary, forwarding stdio and exit code/signal.
 *
 * @param {"guest-sandbox" | "guest-sandbox-daemon"} binaryName
 * @param {string[]} [argv]
 */
export function runBinary(binaryName, argv = process.argv.slice(2)) {
  let binaryPath;
  try {
    binaryPath = resolveBinary(binaryName);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${binaryName}: ${message}\n`);
    process.exit(1);
  }

  const result = spawnSync(binaryPath, argv, { stdio: "inherit" });
  if (result.error) {
    process.stderr.write(
      `${binaryName}: failed to launch ${binaryPath}: ${result.error.message}\n`,
    );
    process.exit(1);
  }
  if (result.signal) {
    process.kill(process.pid, result.signal);
    return;
  }
  process.exit(result.status ?? 1);
}
