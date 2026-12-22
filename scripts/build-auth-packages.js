"use strict";

const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { parseEnv } = require("node:util");
const { version } = require("../package.json");

const root = path.resolve(__dirname, "..");
const authUrl = "https://aethrowire.info";

async function buildAuthPackages() {
  if (process.platform !== "win32") throw new Error("Run this command on Windows to build the Windows installer and Android APK.");

  const localSettings = await fs.readFile(path.join(root, ".env"), "utf8").catch((error) => {
    if (error.code === "ENOENT") return "";
    throw error;
  });
  const clientKey = process.env.DROPSYNC_AUTH_CLIENT_KEY || parseEnv(localSettings).DROPSYNC_AUTH_CLIENT_KEY;
  if (!clientKey || clientKey.length < 32) {
    throw new Error("Set the live DROPSYNC_AUTH_CLIENT_KEY in the local .env file or in the environment.");
  }

  const response = await fetch(`${authUrl}/auth/v1/config`, {
    headers: { apikey: clientKey }, redirect: "error", signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) throw new Error(`Live account settings could not be verified (HTTP ${response.status}).`);
  const settings = await response.json();
  if (!Array.isArray(settings?.providers) || (settings.passwordEnabled !== undefined && typeof settings.passwordEnabled !== "boolean")) {
    throw new Error("The live server did not return DropSync account settings.");
  }

  const output = path.join(root, "dist", "auth");
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), "dropsync-auth-build-"));
  const desktopConfig = path.join(temp, "dropsync-auth-config.json");
  try {
    await fs.writeFile(desktopConfig, JSON.stringify({ url: authUrl, publishableKey: clientKey }), { flag: "wx" });
    const { Arch, Platform, build } = require("electron-builder");
    await build({
      projectDir: root,
      targets: Platform.WINDOWS.createTarget("nsis", Arch.x64),
      publish: "never",
      config: {
        directories: { output: path.join(output, "desktop") },
        extraResources: [{ from: desktopConfig, to: path.basename(desktopConfig) }],
      },
    });
  } finally {
    await fs.unlink(desktopConfig).catch((error) => { if (error.code !== "ENOENT") throw error; });
    await fs.rmdir(temp);
  }

  const android = path.join(root, "android");
  const gradle = spawnSync(process.env.ComSpec || "cmd.exe", ["/d", "/c", "gradlew.bat", "--no-daemon", "assembleDebug"], {
    cwd: android,
    env: { ...process.env, DROPSYNC_AUTH_TYPE: "dropsync", DROPSYNC_AUTH_URL: authUrl, DROPSYNC_AUTH_CLIENT_KEY: clientKey },
    stdio: "inherit",
    windowsHide: true,
  });
  if (gradle.error) throw gradle.error;
  if (gradle.status !== 0) throw new Error(`Android build failed (${gradle.signal || gradle.status}).`);
  const apk = path.join(output, `DropSync-Android-${version}-debug.apk`);
  await fs.copyFile(path.join(android, "app", "build", "outputs", "apk", "debug", "app-debug.apk"), apk);
  console.log(`Windows installer and Android APK built in ${output}`);
}

buildAuthPackages().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
