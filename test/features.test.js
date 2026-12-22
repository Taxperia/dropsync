"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { once } = require("node:events");
const { Store } = require("../src/store");
const { publicIdentity } = require("../src/security");
const { TransferManager } = require("../src/transfer-manager");
const { safeFileName, safeFolder } = require("../src/utils");
const { enforceIncomingPolicy, enforceIncomingFolder } = require("../src/content-policy");
const { createPairLink, parsePairLink } = require("../src/pair-link");
const { collectFiles } = require("../src/local-import");

const CHUNK = 256 * 1024;

async function until(read, timeoutMs = 10_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const value = read();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  throw new Error("Timed out");
}

async function pair(t, settings = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dropsync-features-"));
  const a = new Store(path.join(root, "a")), b = new Store(path.join(root, "b"));
  a.trustDevice({ ...publicIdentity(b.identity), name: "Receiver" });
  b.trustDevice({ ...publicIdentity(a.identity), name: "Sender" });
  a.updateSettings({ retryAttempts: 0 });
  b.updateSettings({ requireIncomingApproval: false, ...settings });
  const link = { cutAfter: Infinity, received: 0, offsets: [], maxParallel: 0, parallel: 0 };
  const receiver = new TransferManager({ store: b, discovery: { get: () => null }, logger: { warn() {} } });
  const peer = http.createServer((req, res) => {
    if (req.url.endsWith("/prepare")) return receiver.prepareIncoming(req, res);
    link.offsets.push(Number(req.headers["x-dropsync-offset"] || 0));
    link.maxParallel = Math.max(link.maxParallel, ++link.parallel);
    res.on("close", () => { link.parallel -= 1; });
    return receiver.receive(req, res);
  });
  // A TCP relay in front of the receiver, so a test can cut the connection like Wi-Fi does.
  const relay = net.createServer((client) => {
    const upstream = net.connect(peer.address().port, "127.0.0.1");
    const end = () => { client.destroy(); upstream.destroy(); };
    client.on("error", end); upstream.on("error", end); client.on("close", end); upstream.on("close", end);
    client.on("data", (chunk) => {
      link.received += chunk.length;
      if (link.received > link.cutAfter) return end();
      if (!upstream.write(chunk)) { client.pause(); upstream.once("drain", () => client.resume()); }
    });
    upstream.pipe(client);
  });
  for (const server of [peer, relay]) { server.listen(0, "127.0.0.1"); await once(server, "listening"); }
  t.after(async () => {
    relay.close(); peer.closeAllConnections(); peer.close();
    await new Promise((resolve) => setTimeout(resolve, 50));
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  });
  const device = { ...publicIdentity(b.identity), name: "Receiver", address: "127.0.0.1", port: relay.address().port, online: true };
  const sender = new TransferManager({ store: a, discovery: { get: (id) => id === device.deviceId ? device : null }, logger: { warn() {} } });
  const stage = (name, contents, folder = "") => {
    const id = crypto.randomUUID(), file = path.join(root, `${id}.bin`);
    fs.writeFileSync(file, contents);
    return { id, name, folder, path: file, size: contents.length, sha256: crypto.createHash("sha256").update(contents).digest("hex") };
  };
  const finished = (id) => until(() => sender.list().find((item) => item.id === id && ["completed", "failed"].includes(item.status)));
  const send = (stagedFile, extra = {}) => sender.send({ deviceId: device.deviceId, stagedFile, ...extra });
  return { a, b, sender, receiver, link, stage, send, finished, downloads: b.settings.downloadDirectory, parts: () => fs.readdirSync(b.settings.downloadDirectory).filter((name) => name.endsWith(".part")) };
}

test("shortening a long name never reveals a blocked extension", () => {
  for (const name of [`${"a".repeat(175)}.exe.zzz`, `${"a".repeat(176)}.exe.`, `${"a".repeat(176)}.exe${" ".repeat(20)}.txt`, `${"a".repeat(172)}.exe...................zzz`, `${"😀".repeat(100)}.exe`]) {
    const safe = safeFileName(name);
    assert.ok(safe.length <= 180 && !/[. ]$/.test(safe), safe);
    if (/\.exe$/i.test(safe)) assert.throws(() => enforceIncomingPolicy(name, {}), /blocked/);
  }
  assert.throws(() => enforceIncomingPolicy(`${"a".repeat(300)}.exe`, {}), /blocked/);
  assert.equal(safeFileName(`${"a".repeat(300)}.jpeg`).length, 180);
  assert.ok(safeFileName(`${"a".repeat(300)}.jpeg`).endsWith(".jpeg"));
});

test("folder names stay inside the receiving folder and cannot rebuild an application", () => {
  assert.equal(safeFolder("Photos/2026/Yaz tatili"), "Photos/2026/Yaz tatili");
  assert.equal(safeFolder(undefined), "");
  for (const value of ["../x", "a/../b", "/etc", "a//b", "a/", "./a", "x".repeat(300), 7, Array(20).fill("a").join("/")]) assert.throws(() => safeFolder(value));
  assert.equal(safeFolder("a\\..\\b/C:"), "a_.._b/C_");
  assert.equal(safeFolder("x/con"), "x/_con");
  assert.equal(safeFolder("Files.{21EC2020-3AEA-1069-A2DD-08002B30309D}"), "Files._21EC2020-3AEA-1069-A2DD-08002B30309D_");
  assert.throws(() => enforceIncomingFolder("Evil.app/Contents/MacOS", {}), /blocked/);
  assert.equal(enforceIncomingFolder("node.js/src", {}), "node.js/src");
});

test("an interrupted transfer continues from the verified part", async (t) => {
  const peer = await pair(t), contents = crypto.randomBytes(CHUNK * 6 + 1234), staged = peer.stage("video.bin", contents);
  peer.link.cutAfter = CHUNK * 4;
  const first = await peer.finished((await peer.send(staged)).id);
  assert.equal(first.status, "failed");
  const record = await until(() => peer.b.transfers.find((item) => item.status === "failed" && item.partialPath));
  assert.match(record.error, /kept for 24 hours/);
  assert.equal(peer.receiver.list().some((item) => "partialPath" in item), false);
  peer.link.cutAfter = Infinity; peer.link.received = 0;
  const second = await peer.finished((await peer.send(staged, { operationId: first.operationId })).id);
  assert.equal(second.status, "completed", second.error);
  assert.ok(peer.link.offsets[1] >= CHUNK, `resumed at ${peer.link.offsets[1]}`);
  assert.ok(peer.link.received < contents.length - peer.link.offsets[1] + CHUNK, "only the missing part is sent again");
  assert.deepEqual(fs.readFileSync(path.join(peer.downloads, "video.bin")), contents);
  assert.deepEqual(peer.parts(), []);
});

test("a changed partial file is detected and never published", async (t) => {
  const peer = await pair(t), contents = crypto.randomBytes(CHUNK * 5), staged = peer.stage("data.bin", contents);
  peer.link.cutAfter = CHUNK * 3;
  const first = await peer.finished((await peer.send(staged)).id);
  const record = await until(() => peer.b.transfers.find((item) => item.partialPath && item.status === "failed"));
  const handle = fs.openSync(record.partialPath, "r+"); fs.writeSync(handle, Buffer.from("changed"), 0, 7, 10); fs.closeSync(handle);
  peer.link.cutAfter = Infinity;
  const second = await peer.finished((await peer.send(staged, { operationId: first.operationId })).id);
  assert.equal(second.status, "failed");
  assert.deepEqual(fs.readdirSync(peer.downloads), []);
});

test("a cancelled transfer and an expired part leave nothing behind", async (t) => {
  const peer = await pair(t), staged = peer.stage("old.bin", crypto.randomBytes(CHUNK * 5));
  peer.link.cutAfter = CHUNK * 3;
  await peer.finished((await peer.send(staged)).id);
  const record = await until(() => peer.b.transfers.find((item) => item.partialPath && item.status === "failed"));
  assert.equal(peer.parts().length, 1);
  const reopened = new Store(path.dirname(peer.downloads));
  assert.equal(peer.parts().length, 1, "a restart keeps a fresh part");
  record.updatedAt = new Date(Date.now() - 25 * 60 * 60_000).toISOString();
  peer.b.addTransfer(record);
  assert.equal(new Store(path.dirname(peer.downloads)).transfers.some((item) => item.partialPath), false);
  assert.ok(reopened);
  assert.deepEqual(peer.parts(), []);
});

test("one decision covers a folder, but not more than it showed", async (t) => {
  const peer = await pair(t, { requireIncomingApproval: true });
  const files = ["a", "b", "c", "d", "e"].map((name, index) => peer.stage(`${name}.txt`, Buffer.from(name.repeat(index + 1)), index % 2 ? "Trip/Day 1" : "Trip"));
  const batch = { id: crypto.randomUUID(), count: files.length, size: files.reduce((sum, file) => sum + file.size, 0) };
  const jobs = [];
  for (const file of files) jobs.push(await peer.send(file, { batch }));
  const [request] = await until(() => peer.receiver.approvals.requests.size === 3 && peer.receiver.approvals.list());
  assert.equal(peer.receiver.approvals.list().length, 1);
  assert.deepEqual(request.batch, { count: 5, size: batch.size });
  peer.receiver.decideIncoming(request.id, true);
  for (const job of jobs) assert.equal((await peer.finished(job.id)).status, "completed");
  assert.equal(peer.link.maxParallel <= 3, true);
  assert.deepEqual(fs.readdirSync(path.join(peer.downloads, "Trip")).sort(), ["Day 1", "a.txt", "c.txt", "e.txt"]);
  assert.equal(fs.readFileSync(path.join(peer.downloads, "Trip", "Day 1", "b.txt"), "utf8"), "bb");
  const extra = await peer.send(peer.stage("extra.txt", Buffer.from("not announced")), { batch });
  await until(() => peer.receiver.approvals.list().length === 1);
  peer.receiver.decideIncoming(peer.receiver.approvals.list()[0].id, false);
  assert.equal((await peer.finished(extra.id)).status, "failed");
  assert.equal(fs.existsSync(path.join(peer.downloads, "extra.txt")), false);
});

test("a device rule decides who may send without asking", async (t) => {
  const peer = await pair(t, { requireIncomingApproval: true }), id = peer.a.identity.deviceId;
  peer.b.setIncomingRule(id, "auto");
  assert.equal((await peer.finished((await peer.send(peer.stage("auto.txt", Buffer.from("1")))).id)).status, "completed");
  peer.b.setIncomingRule(id, "block");
  const blocked = await peer.finished((await peer.send(peer.stage("blocked.txt", Buffer.from("2")))).id);
  assert.equal(blocked.status, "failed"); assert.match(blocked.error, /does not accept/);
  peer.b.updateSettings({ requireIncomingApproval: false }); peer.b.setIncomingRule(id, "ask");
  const asked = await peer.send(peer.stage("ask.txt", Buffer.from("3")));
  await until(() => peer.receiver.approvals.list().length);
  peer.receiver.decideIncoming(asked.id, true);
  assert.equal((await peer.finished(asked.id)).status, "completed");
  assert.throws(() => peer.b.setIncomingRule(id, "always"));
  peer.b.setIncomingRule(id, "default");
  peer.b.policy.settings.requireIncomingApproval = true;
  assert.throws(() => peer.b.setIncomingRule(id, "auto"), /organization/);
  peer.b.getTrustedDevice(id).incoming = "auto";
  assert.equal(peer.receiver.approvals.automatic(peer.b.getTrustedDevice(id)), false);
});

test("a receiver at its limit makes the sender wait instead of failing", async (t) => {
  const peer = await pair(t, { maxConcurrentIncoming: 1 });
  const jobs = [];
  for (let index = 0; index < 5; index++) jobs.push(await peer.send(peer.stage(`${index}.bin`, crypto.randomBytes(CHUNK * 2))));
  for (const job of jobs) assert.equal((await peer.finished(job.id)).status, "completed");
});

test("a pairing link names one device and only private addresses", () => {
  const deviceId = "ab".repeat(16);
  const link = createPairLink({ deviceId, code: "482917", port: 47821, addresses: ["100.80.1.2", "8.8.8.8", "192.168.1.10"] });
  assert.equal(link, `dropsync://pair?v=1&i=${deviceId}&c=482917&a=192.168.1.10:47821,100.80.1.2:47821`);
  assert.deepEqual(parsePairLink(link), { deviceId, code: "482917", targets: [{ host: "192.168.1.10", port: 47821 }, { host: "100.80.1.2", port: 47821 }] });
  assert.equal(createPairLink({ deviceId, code: "482917", port: 1, addresses: ["8.8.8.8"] }), null);
  for (const bad of ["", null, "https://example.com", link.replace("192.168.1.10", "8.8.8.8"), link.replace("47821", "99999"), `${link}&x=1`, link.replace("482917", "48291"), link.replace("v=1", "v=2")]) assert.throws(() => parsePairLink(bad), /pairing code/);
});

test("Explorer selections keep folder names and skip links", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dropsync-import-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const folder = path.join(root, "Trip"); fs.mkdirSync(path.join(folder, "Day 1"), { recursive: true });
  fs.writeFileSync(path.join(folder, "a.txt"), "a"); fs.writeFileSync(path.join(folder, "Day 1", "b.txt"), "b"); fs.writeFileSync(path.join(root, "secret.txt"), "s");
  try { fs.symlinkSync(root, path.join(folder, "link"), "junction"); } catch { /* links need a privilege on some systems */ }
  const files = collectFiles([folder, path.join(root, "secret.txt"), "relative.txt"], 10).map(({ name, folder: at }) => `${at}/${name}`).sort();
  assert.deepEqual(files, ["/secret.txt", "Trip/Day 1/b.txt", "Trip/a.txt"]);
  assert.throws(() => collectFiles([folder], 1), /up to 1/);
});
