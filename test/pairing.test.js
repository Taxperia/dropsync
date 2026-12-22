"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { PairingExchange, _internals: { generator, multiply, intermediateKey } } = require("../src/pairing");
const { createIdentity, publicIdentity, sealWithKey, openWithKey } = require("../src/security");
const { publishWithoutReplacing } = require("../src/transfer-manager");
const { enforceIncomingPolicy } = require("../src/content-policy");

const identities = () => ({ initiator: publicIdentity(createIdentity()), responder: publicIdentity(createIdentity()) });
function exchangePair({ code = "123456", otherCode = code, people = identities(), otherPeople = people } = {}) {
  const requestId = crypto.randomUUID();
  const initiator = new PairingExchange({ role: "initiator", code, requestId, ...people });
  const responder = new PairingExchange({ role: "responder", code: otherCode, requestId, ...otherPeople });
  return { requestId, first: initiator.finish(responder.share), second: responder.finish(initiator.share) };
}

test("the key exchange matches the published CPace X25519/SHA-512 vectors", () => {
  const vector = require("./fixtures/cpace-x25519-sha512.json");
  const bytes = (name) => Buffer.from(vector[name], "hex");
  const point = generator(vector.PRS, bytes("CI"), bytes("sid"));
  assert.equal(point.toString("hex"), vector.g);
  assert.equal(multiply(bytes("ya"), point).toString("hex"), vector.Ya);
  assert.equal(multiply(bytes("yb"), point).toString("hex"), vector.Yb);
  assert.equal(multiply(bytes("ya"), bytes("Yb")).toString("hex"), vector.K);
  assert.equal(multiply(bytes("yb"), bytes("Ya")).toString("hex"), vector.K);
  assert.equal(intermediateKey(bytes("sid"), bytes("K"), bytes("Ya"), vector.ADa, bytes("Yb"), vector.ADb).toString("hex"), vector.ISK_IR);
});

test("both devices derive the same keys only with the same code and identities", () => {
  const { requestId, first, second } = exchangePair();
  assert.deepEqual(first, second);
  assert.equal(new Set([first.confirmation, first.initiatorKey, first.responderKey].map((key) => key.toString("hex"))).size, 3);
  const sealed = sealWithKey(first.initiatorKey, requestId, { name: "Sender" });
  assert.deepEqual(openWithKey(second.initiatorKey, requestId, sealed), { name: "Sender" });
  assert.throws(() => openWithKey(second.responderKey, requestId, sealed));
  assert.throws(() => openWithKey(second.initiatorKey, crypto.randomUUID(), sealed));

  const wrongCode = exchangePair({ otherCode: "123457" });
  assert.notDeepEqual(wrongCode.first.confirmation, wrongCode.second.confirmation);
  const people = identities();
  for (const role of ["initiator", "responder"]) {
    const swapped = exchangePair({ people, otherPeople: { ...people, [role]: publicIdentity(createIdentity()) } });
    assert.notDeepEqual(swapped.first.confirmation, swapped.second.confirmation);
  }
});

test("key shares that would cancel the secret are rejected", () => {
  const exchange = new PairingExchange({ role: "initiator", code: "123456", requestId: crypto.randomUUID(), ...identities() });
  const one = Buffer.alloc(32); one[0] = 1;
  for (const share of [Buffer.alloc(32), one, Buffer.alloc(31), Buffer.alloc(0)]) assert.throws(() => exchange.finish(share));
});

test("saving falls back to an exclusive copy where hard links are unavailable", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "dropsync-publish-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const source = path.join(root, "source"), target = path.join(root, "target");
  fs.writeFileSync(source, "new");
  t.mock.method(fs, "linkSync", () => { throw Object.assign(new Error("not supported"), { code: "EPERM" }); });
  publishWithoutReplacing(source, target);
  assert.equal(fs.readFileSync(target, "utf8"), "new");
  fs.writeFileSync(target, "existing");
  assert.throws(() => publishWithoutReplacing(source, target), { code: "EEXIST" });
  assert.equal(fs.readFileSync(target, "utf8"), "existing");
});

test("disk images, app packages and macro add-ins are blocked on both platforms", () => {
  for (const name of ["a.vhdx", "a.MSIX", "a.appinstaller", "a.xll", "a.msc", "a.ps1xml", "a.xlsb", "a.search-ms"]) {
    assert.throws(() => enforceIncomingPolicy(name, {}), /blocked/);
    assert.equal(enforceIncomingPolicy(name, { allowExecutableFiles: true }), name);
  }
  const java = fs.readFileSync(path.join(__dirname, "../android/app/src/main/java/com/dropsync/app/AndroidReceiver.java"), "utf8");
  const android = java.match(/EXECUTABLE = [^;]+;/)[0].match(/"[^"]+"/g).map((item) => `.${item.slice(1, -1)}`).sort();
  assert.deepEqual(android, [...require("../src/content-policy").EXECUTABLE_EXTENSIONS].sort());
});
