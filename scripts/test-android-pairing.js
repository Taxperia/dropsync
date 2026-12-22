"use strict";

// Compares the production Android pairing exchange with Node. Needs a JDK 17+ and the
// Bouncy Castle version from android/app/build.gradle in DROPSYNC_BCPROV_JAR.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { createIdentity, publicIdentity } = require("../src/security");
const { PairingExchange } = require("../src/pairing");
const vector = require("../test/fixtures/cpace-x25519-sha512.json");

const root = path.resolve(__dirname, "..");
const bcJar = process.env.DROPSYNC_BCPROV_JAR;
assert.ok(bcJar && fs.existsSync(bcJar), "Set DROPSYNC_BCPROV_JAR to bcprov-jdk18on-1.79.jar");
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "dropsync-android-pairing-"));

function run(command, args) {
  const executable = process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, "bin", command) : command;
  const result = spawnSync(executable, args, { encoding: "utf8", windowsHide: true });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout.trim();
}

try {
  run("javac", ["-encoding", "UTF-8", "-cp", bcJar, "-d", temp,
    path.join(root, "android/app/src/main/java/com/dropsync/app/PairingExchange.java"), path.join(root, "test/android/PairingInterop.java")]);
  const java = (...args) => run("java", ["-cp", [temp, bcJar].join(path.delimiter), "com.dropsync.app.PairingInterop", ...args]);
  assert.equal(java("vector", vector.PRS, vector.CI, vector.sid, vector.ya), `${vector.g} ${vector.Ya}`);

  const initiator = publicIdentity(createIdentity()), responder = publicIdentity(createIdentity());
  const fields = [initiator, responder].flatMap((identity) => [identity.deviceId, identity.signingPublicKey, identity.exchangePublicKey]);
  for (const nodeRole of ["initiator", "responder"]) {
    const javaRole = nodeRole === "initiator" ? "responder" : "initiator";
    const requestId = crypto.randomUUID();
    const node = new PairingExchange({ role: nodeRole, code: "482917", requestId, initiator, responder });
    const answer = (code, peerShare = node.share) => java(javaRole, code, requestId, ...fields, crypto.randomBytes(32).toString("hex"), peerShare.toString("hex"));
    const compare = (output) => {
      const [share, confirmation, session, initiatorKey, responderKey] = output.split(" ");
      const keys = node.finish(Buffer.from(share, "hex"));
      return keys.confirmation.toString("hex") === confirmation && Buffer.from(keys.session, "base64url").toString("hex") === session
        && keys.initiatorKey.toString("hex") === initiatorKey && keys.responderKey.toString("hex") === responderKey;
    };
    assert.equal(compare(answer("482917")), true);
    assert.equal(compare(answer("482918")), false);
    assert.equal(answer("482917", Buffer.alloc(32)), "rejected");
  }
  console.log("Android and Node derive the same pairing keys in both roles and reject a wrong code and an invalid key share.");
} finally {
  fs.rmSync(temp, { recursive: true, force: true });
}
