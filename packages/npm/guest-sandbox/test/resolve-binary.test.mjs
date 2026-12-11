import assert from "node:assert/strict";
import test from "node:test";
import { PLATFORM_PACKAGES, resolveBinary } from "../lib/index.js";

test("resolveBinary maps supported platforms to scoped package binaries", () => {
  const seen = [];
  const resolve = (specifier) => {
    seen.push(specifier);
    return `/resolved/${specifier}`;
  };

  assert.equal(
    resolveBinary("guest-sandbox", {
      platform: "darwin",
      arch: "arm64",
      resolve,
    }),
    "/resolved/@guest-sandbox/darwin-arm64/bin/guest-sandbox",
  );
  assert.equal(
    resolveBinary("guest-sandbox-daemon", {
      platform: "linux",
      arch: "x64",
      resolve,
    }),
    "/resolved/@guest-sandbox/linux-x64/bin/guest-sandbox-daemon",
  );
  assert.equal(
    resolveBinary("guest-sandbox", {
      platform: "linux",
      arch: "arm64",
      resolve,
    }),
    "/resolved/@guest-sandbox/linux-arm64/bin/guest-sandbox",
  );
  assert.equal(
    resolveBinary("guest-sandbox-daemon", {
      platform: "win32",
      arch: "x64",
      resolve,
    }),
    "/resolved/@guest-sandbox/win32-x64/bin/guest-sandbox-daemon.exe",
  );
  assert.equal(seen.length, 4);
  assert.equal(Object.keys(PLATFORM_PACKAGES).length, 4);
});

test("resolveBinary rejects unsupported platforms and unknown binaries", () => {
  assert.throws(
    () => resolveBinary("guest-sandbox", { platform: "darwin", arch: "x64" }),
    /Unsupported platform darwin-x64/,
  );
  assert.throws(
    () => resolveBinary("not-a-binary", { platform: "darwin", arch: "arm64" }),
    /Unsupported guest-sandbox binary/,
  );
});

test("resolveBinary surfaces actionable message when optionalDependency is missing", () => {
  assert.throws(
    () =>
      resolveBinary("guest-sandbox", {
        platform: "linux",
        arch: "x64",
        resolve: () => {
          throw new Error("Cannot find module");
        },
      }),
    /without --no-optional/,
  );
});
