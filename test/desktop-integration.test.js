"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DesktopIntegration, sentPaths } = require("../desktop/integration");
const { translate, TR } = require("../i18n");
const { encode } = require("../qr");

function fixture(t) {
  const appData = fs.mkdtempSync(path.join(os.tmpdir(), "dropsync-integration-"));
  t.after(() => fs.rmSync(appData, { recursive: true, force: true }));
  fs.mkdirSync(path.join(appData, "Microsoft", "Windows", "SendTo"), { recursive: true });
  const registry = new Map(); let login = false;
  const run = async ([verb, key, ...rest]) => {
    if (verb === "add") { registry.set(`${key}|${rest[0] === "/ve" ? "" : rest[1]}`, rest[rest.indexOf("/d") + 1]); return ""; }
    if (verb === "delete") { for (const name of [...registry.keys()]) if (name.startsWith(key)) registry.delete(name); return ""; }
    if (!registry.has(`${key}|`)) throw new Error("not found");
    return registry.get(`${key}|`);
  };
  const app = { isPackaged: true, getPath: () => appData, getLoginItemSettings: () => ({ openAtLogin: login }), setLoginItemSettings: (value) => { login = value.openAtLogin; } };
  const shell = { writeShortcutLink: (file) => { fs.writeFileSync(file, "link"); return true; } };
  return { registry, app, integration: new DesktopIntegration({ app, shell, label: () => "Send with DropSync", run, executable: "C:\\Apps\\DropSync\\DropSync.exe", platform: "win32" }) };
}

test("Windows integration starts off, reports the real state and removes everything it added", async (t) => {
  const { registry, integration } = fixture(t);
  assert.deepEqual(await integration.request(null), { available: true, openAtLogin: false, explorerMenu: false });
  assert.deepEqual(await integration.request({ openAtLogin: true, explorerMenu: true }), { available: true, openAtLogin: true, explorerMenu: true });
  assert.equal(registry.get("HKCU\\Software\\Classes\\*\\shell\\DropSync\\command|"), '"C:\\Apps\\DropSync\\DropSync.exe" --send "%1"');
  assert.equal(fs.existsSync(integration.sendTo), true);
  registry.set("HKCU\\Software\\Classes\\*\\shell\\DropSync\\command|", "another program");
  assert.equal((await integration.request(null)).explorerMenu, false);
  assert.deepEqual(await integration.request({ openAtLogin: false, explorerMenu: false }), { available: true, openAtLogin: false, explorerMenu: false });
  assert.equal(registry.size, 0);
  assert.equal(fs.existsSync(integration.sendTo), false);
});

test("a development run cannot change Windows", async (t) => {
  const { app, integration, registry } = fixture(t); app.isPackaged = false;
  await assert.rejects(integration.request({ explorerMenu: true }), /Install DropSync/);
  assert.deepEqual(await integration.request(null), { available: false });
  assert.equal(registry.size, 0);
});

test("only full paths after --send are taken from the command line", () => {
  const file = path.resolve("a.txt");
  assert.deepEqual(sentPaths(["DropSync.exe", file]), []);
  assert.deepEqual(sentPaths(["DropSync.exe", "--send", file, "--inspect", "relative.txt"]), [file]);
});

test("Turkish text keeps names, numbers and spacing", () => {
  assert.equal(translate("Settings"), "Ayarlar");
  assert.equal(translate("3 files from Studio PC"), "Studio PC cihazından 3 dosya");
  assert.equal(translate(" Encrypted "), " Şifreli ");
  assert.equal(translate("Sending to Settings"), "Alıcı: Settings");
  assert.equal(translate("holiday.jpg"), "holiday.jpg");
  assert.equal(translate("constructor"), "constructor");
  for (const [english, turkish] of Object.entries(TR)) assert.ok(turkish && english === english.trim().replace(/\s+/g, " "), english);
});

test("QR matrices have the standard fixed patterns and reject text that does not fit", () => {
  const grid = encode("dropsync://pair?v=1&i=00000000000000000000000000000000&c=123456&a=192.168.1.20:47821");
  assert.equal(grid.length, 37);
  assert.deepEqual(grid[0].slice(0, 8), [1, 1, 1, 1, 1, 1, 1, 0]);
  assert.equal(grid[grid.length - 8][8], 1);
  assert.throws(() => encode("x".repeat(214)), /too long/);
});
