"use strict";

// Pairing v2: CPace (draft-irtf-cfrg-cpace, X25519 + SHA-512). Neither device sends the
// code, or anything that lets a listener or an impostor test guesses offline: each
// attempt allows one guess, and the host closes the session after a few attempts.
const crypto = require("node:crypto");

const PAIRING_VERSION = 2;
const LABEL = "DropSync pairing v2";
const DSI = Buffer.from("CPace255");
const P = 2n ** 255n - 19n;
const J = 486662n;
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

function mod(value) { const result = value % P; return result < 0n ? result + P : result; }
function power(base, exponent) {
  let result = 1n, factor = mod(base);
  for (let left = exponent; left > 0n; left >>= 1n) { if (left & 1n) result = mod(result * factor); factor = mod(factor * factor); }
  return result;
}
function decodeLittleEndian(bytes) {
  const copy = Buffer.from(bytes).reverse(); copy[0] &= 0x7f;
  return BigInt(`0x${copy.toString("hex")}`);
}
function encodeLittleEndian(value) { return Buffer.from(value.toString(16).padStart(64, "0"), "hex").reverse(); }

// Every part is prefixed with its LEB128 length, so parts cannot be shifted into each other.
function withLength(part) {
  const bytes = Buffer.from(part), prefix = [];
  let length = bytes.length;
  do { prefix.push(length < 128 ? length : (length & 0x7f) | 0x80); length = Math.floor(length / 128); } while (length);
  return Buffer.concat([Buffer.from(prefix), bytes]);
}
function lengthValue(...parts) { return Buffer.concat(parts.map(withLength)); }

function mapToCurve(r) {
  const v = mod(-J * power(1n + 2n * r * r, P - 2n));
  const isSquare = power(v * (v * v + J * v + 1n), (P - 1n) / 2n) !== P - 1n;
  return isSquare ? v : mod(-v - J);
}

function generator(code, context, sessionId) {
  const secret = Buffer.from(code);
  const padding = Buffer.alloc(Math.max(0, 128 - 1 - withLength(secret).length - withLength(DSI).length));
  const hash = crypto.createHash("sha512").update(lengthValue(DSI, secret, padding, context, sessionId)).digest().subarray(0, 32);
  return encodeLittleEndian(mapToCurve(mod(decodeLittleEndian(hash))));
}

function multiply(scalar, point) {
  if (!Buffer.isBuffer(point) || point.length !== 32) throw new Error("Invalid pairing key share");
  // Throws for low-order points, whose result would not depend on the secret.
  return crypto.diffieHellman({
    privateKey: crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, scalar]), type: "pkcs8", format: "der" }),
    publicKey: crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, point]), type: "spki", format: "der" }),
  });
}

function intermediateKey(sessionId, shared, initiatorShare, initiatorData, responderShare, responderData) {
  return crypto.createHash("sha512").update(lengthValue("CPace255_ISK", sessionId, shared))
    .update(lengthValue(initiatorShare, initiatorData)).update(lengthValue(responderShare, responderData)).digest();
}

function identityBytes(identity) { return lengthValue(identity.deviceId, identity.signingPublicKey, identity.exchangePublicKey); }

class PairingExchange {
  // Both identities are bound to the exchange, so a relay cannot swap either of them.
  constructor({ role, code, requestId, initiator, responder, scalar = crypto.randomBytes(32) }) {
    this.role = role;
    this.sessionId = Buffer.from(requestId);
    this.initiatorData = identityBytes(initiator);
    this.scalar = scalar;
    this.share = multiply(scalar, generator(code, lengthValue(LABEL, identityBytes(responder)), this.sessionId));
  }

  finish(peerShare) {
    const shared = multiply(this.scalar, peerShare);
    const [first, second] = this.role === "initiator" ? [this.share, peerShare] : [peerShare, this.share];
    const secret = intermediateKey(this.sessionId, shared, first, this.initiatorData, second, "");
    const derive = (purpose) => Buffer.from(crypto.hkdfSync("sha256", secret, this.sessionId, `${LABEL}\0${purpose}`, 32));
    return { confirmation: derive("responder confirmation"), session: derive("session").toString("base64url"), initiatorKey: derive("initiator"), responderKey: derive("responder") };
  }
}

function pairingProof(role, session, identity, payload) {
  return { protocol: LABEL, role, session, identity, name: payload.name, deviceType: payload.deviceType, port: payload.port };
}

module.exports = { PAIRING_VERSION, PairingExchange, pairingProof, _internals: { generator, multiply, intermediateKey } };
