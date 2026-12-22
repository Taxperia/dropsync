"use strict";
const { execFile } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

// Everything here is off until the person turns it on, applies to the current user only
// and is read back from the operating system, so the switches show what is really set.
const MENU_KEYS = ["HKCU\\Software\\Classes\\*\\shell\\DropSync", "HKCU\\Software\\Classes\\Directory\\shell\\DropSync"];
const LOGIN = { name: "DropSync", args: ["--hidden"] };

function registry(args) {
  return new Promise((resolve, reject) => {
    execFile(path.join(process.env.SystemRoot || "C:\\Windows", "System32", "reg.exe"), args, { windowsHide: true, timeout: 10_000 }, (error, output) => error ? reject(error) : resolve(output));
  });
}

class DesktopIntegration {
  constructor({ app, shell, label, run = registry, executable = process.execPath, platform = process.platform }) {
    Object.assign(this, { app, shell, label, run, executable, platform });
    this.command = `"${executable}" --send "%1"`;
    this.queue = Promise.resolve();
  }
  get sendTo() { return path.join(this.app.getPath("appData"), "Microsoft", "Windows", "SendTo", "DropSync.lnk"); }

  async state() {
    const available = this.app.isPackaged && ["win32", "darwin"].includes(this.platform);
    if (!available) return { available: false };
    const openAtLogin = this.app.getLoginItemSettings(this.platform === "win32" ? { args: LOGIN.args } : {}).openAtLogin === true;
    if (this.platform !== "win32") return { available, openAtLogin };
    let explorerMenu = true;
    for (const key of MENU_KEYS) {
      try { if (!(await this.run(["query", `${key}\\command`, "/ve"])).includes(this.command)) explorerMenu = false; }
      catch { explorerMenu = false; }
    }
    return { available, openAtLogin, explorerMenu };
  }

  request(change) {
    const result = this.queue.then(async () => {
      if (change) await this.apply(change);
      return this.state();
    });
    this.queue = result.catch(() => {});
    return result;
  }

  async apply(change) {
    if (!this.app.isPackaged) throw new Error("Install DropSync to use this setting");
    if (typeof change.openAtLogin === "boolean") {
      this.app.setLoginItemSettings({ openAtLogin: change.openAtLogin, ...(this.platform === "win32" ? LOGIN : {}) });
    }
    if (typeof change.explorerMenu === "boolean") {
      if (this.platform !== "win32") throw new Error("This setting is only available on Windows");
      if (change.explorerMenu) {
        for (const key of MENU_KEYS) {
          await this.run(["add", key, "/ve", "/t", "REG_SZ", "/d", this.label(), "/f"]);
          await this.run(["add", key, "/v", "Icon", "/t", "REG_SZ", "/d", `"${this.executable}",0`, "/f"]);
          await this.run(["add", `${key}\\command`, "/ve", "/t", "REG_SZ", "/d", this.command, "/f"]);
        }
        this.shell.writeShortcutLink(this.sendTo, "create", { target: this.executable, args: "--send", description: "DropSync" });
      } else {
        for (const key of MENU_KEYS) { try { await this.run(["delete", key, "/f"]); } catch { /* it was not there */ } }
        fs.rmSync(this.sendTo, { force: true });
      }
    }
  }
}

// Paths after --send. Explorer passes full paths, so nothing else is accepted.
function sentPaths(argv) {
  const start = argv.indexOf("--send");
  return start < 0 ? [] : argv.slice(start + 1).filter((item) => path.isAbsolute(item)).slice(0, 500);
}

module.exports = { DesktopIntegration, sentPaths, MENU_KEYS };
