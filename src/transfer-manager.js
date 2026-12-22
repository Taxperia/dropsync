"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { once } = require("node:events");
const {
  CHUNK_SIZE,
  createEphemeralExchange,
  decryptChunk,
  deriveTransferKey,
  encryptChunk,
  signObject,
  verifyObject,
  sealFileInfo,
  openFileInfo,
  transferReceipt,
  timingSafeStringEqual,
} = require("./security");
const { uniquePath } = require("./utils");
const { IncomingApprovals, batchKey } = require("./incoming-approvals");
const { enforceIncomingPolicy, enforceIncomingFolder, markReceivedFile } = require("./content-policy");
const { ThreatScanner } = require("./threat-scanner");
const { BandwidthLimiter } = require("./bandwidth");

const MAX_PARALLEL_SENDS = 3;
const MAX_BATCH_FILES = 500;
const BATCH_TTL_MS = 2 * 60 * 60_000;

function publicTransfer(transfer) {
  const { request, waiters, sourcePath, targetPath, scanAbort, partialPath, receivingDirectory, hasSlot, superseded, noResume, ...safe } = transfer;
  return safe;
}

function expectedWireSize(size, chunkSize = CHUNK_SIZE) {
  return size + Math.ceil(size / chunkSize) * 24;
}

class TransferManager {
  constructor({ store, discovery, onEvent, logger = console }) {
    this.store = store;
    this.discovery = discovery;
    this.onEvent = onEvent;
    this.logger = logger;
    this.active = new Map();
    this.seenTransferIds = new Map();
    this.receivingIds = new Set();
    this.receiveJobs = new Map();
    this.reservedPlaces = new Map();
    this.slotWaiters = [];
    this.authorizedBatches = new Map();
    this.scanner = new ThreatScanner(store);
    this.uploadLimit = new BandwidthLimiter(() => store.settings.uploadLimitKBps * 1024);
    this.downloadLimit = new BandwidthLimiter(() => store.settings.downloadLimitKBps * 1024);
    this.remoteLimits = new Map();
    this.authorizedOperations = new Map();
    this.deniedOperations = new Map();
    this.approvals = new IncomingApprovals({ store, onChange: (pending) => this.onEvent?.("incoming", pending) });
  }

  list() {
    const liveIds = new Set(this.active.keys());
    const live = [...this.active.values()].map(publicTransfer);
    const historic = this.store.transfers.filter((item) => !liveIds.has(item.id)).map(publicTransfer);
    return [...live, ...historic].slice(0, 500);
  }

  emit(transfer) {
    const safe = publicTransfer(transfer);
    this.onEvent?.("transfer", safe);
    this.store.addTransfer({ ...safe, ...(transfer.partialPath ? { partialPath: transfer.partialPath, receivingDirectory: transfer.receivingDirectory } : {}) });
  }

  update(transfer, patch, persist = false) {
    Object.assign(transfer, patch, { updatedAt: new Date().toISOString() });
    this.onEvent?.("transfer", publicTransfer(transfer));
    if (persist) this.store.addTransfer({ ...publicTransfer(transfer), ...(transfer.partialPath ? { partialPath: transfer.partialPath, receivingDirectory: transfer.receivingDirectory } : {}) });
  }

  async send({ deviceId, stagedFile, operationId, retryOf, batch }) {
    const discovered = this.discovery.get(deviceId);
    const trusted = this.store.getTrustedDevice(deviceId);
    if (!discovered || !discovered.online) throw new Error("Device is not online");
    if (!trusted) throw new Error("Device must be paired before sending");
    if (this.store.settings.sendingEnabled === false) throw new Error("Sending is disabled by device policy");
    this.assertTrusted(deviceId, discovered);
    if (!stagedFile || !fs.existsSync(stagedFile.path)) throw new Error("Staged file is missing");

    const id = crypto.randomUUID();
    const transfer = {
      id,
      operationId: operationId || id,
      retryOf: retryOf || null,
      direction: "send",
      deviceId,
      deviceName: discovered.name,
      fileName: stagedFile.name,
      folder: stagedFile.folder || "",
      batch: batch || null,
      size: stagedFile.size,
      sha256: stagedFile.sha256,
      stagedFileId: stagedFile.id,
      bytesTransferred: 0,
      progress: 0,
      status: "connecting",
      encrypted: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      paused: false,
      cancelled: false,
      waiters: [],
      sourcePath: stagedFile.path,
      request: null,
      scanAbort: new AbortController(),
    };
    this.active.set(id, transfer);
    this.emit(transfer);
    this.runJob(transfer, discovered, trusted).catch((error) => {
      if (transfer.cancelled) return;
      transfer.request?.destroy();
      this.update(transfer, { status: "failed", error: error.message }, true);
      this.active.delete(transfer.id);
      this.logger.warn(`Transfer ${transfer.id} failed: ${error.message}`);
    });
    return publicTransfer(transfer);
  }

  async waitIfPaused(transfer) {
    while (transfer.paused && !transfer.cancelled) {
      await new Promise((resolve) => transfer.waiters.push(resolve));
    }
    if (transfer.cancelled) throw new Error("Transfer cancelled");
  }

  assertTrusted(id, pinned) {
    const current = this.store.getTrustedDevice(id);
    if (!current || !this.store.peerAllowed(id) || current.signingPublicKey !== pinned.signingPublicKey || current.exchangePublicKey !== pinned.exchangePublicKey) throw new Error("Device trust was removed or its identity changed");
  }

  stillTrusted(id, pinned) {
    try { this.assertTrusted(id, pinned); return true; } catch { return false; }
  }

  revokeDevice(id) {
    for (const [key] of this.authorizedBatches) if (key.startsWith(id + ":")) this.authorizedBatches.delete(key);
    for (const [key] of this.authorizedOperations) if (key.startsWith(id + ":")) this.authorizedOperations.delete(key);
    for (const item of this.approvals.requests.values()) if (item.meta.senderId === id) this.approvals.settle(item, "rejected");
    for (const transfer of [...this.active.values()]) if (transfer.deviceId === id) this.control(transfer.id, "cancel");
  }

  // Receivers limit parallel files, so a large selection waits here instead of being refused.
  async waitForSlot(transfer) {
    while (!transfer.cancelled) {
      const busy = [...this.active.values()].filter((item) => item.direction === "send" && item.deviceId === transfer.deviceId && item.hasSlot).length;
      if (busy < MAX_PARALLEL_SENDS) { transfer.hasSlot = true; return; }
      if (!transfer.paused && transfer.status !== "queued") this.update(transfer, { status: "queued" });
      await new Promise((resolve) => this.slotWaiters.push(resolve));
    }
    throw new Error("Transfer cancelled");
  }

  releaseSlot(transfer) {
    transfer.hasSlot = false;
    this.slotWaiters.splice(0).forEach((resolve) => resolve());
  }

  async runJob(transfer, discovered, trusted) {
    await this.waitForSlot(transfer);
    try { return await this.runAttempts(transfer, discovered, trusted); }
    finally { this.releaseSlot(transfer); }
  }

  async runAttempts(transfer, discovered, trusted) {
    let connections = 0;
    for (let attempt = 0; ; attempt++) {
      transfer.wireId = connections++ ? crypto.randomUUID() : transfer.id;
      try { return await this.runSend(transfer, this.discovery.get(transfer.deviceId) || discovered, trusted); }
      catch (error) {
        transfer.request?.destroy();
        if (!transfer.cancelled && !transfer.noResume && /Resume point is unavailable/.test(error.message)) { transfer.noResume = true; attempt -= 1; continue; }
        if (transfer.cancelled || transfer.status === "scanning" || attempt >= this.store.settings.retryAttempts || !/\(429\)|ECONNRESET|ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ETIMEDOUT|EPIPE|timed out|socket hang up|aborted/i.test(`${error.code || ""} ${error.message}`)) throw error;
        const retryAt = Date.now() + Math.min(30000, 5000 * 2 ** attempt);
        this.update(transfer, { status: "retrying", retryCount: attempt + 1, retryAt, error: "Connection interrupted. Retrying the verified file.", bytesTransferred: 0, progress: 0 }, true);
        while (Date.now() < retryAt) { await this.waitIfPaused(transfer); this.assertTrusted(transfer.deviceId, trusted); await new Promise((resolve) => setTimeout(resolve, 250)); }
      }
    }
  }

  operation(meta) { return `${meta.senderId}:${meta.operationId || meta.transferId}`; }
  authorized(meta) {
    const lease = this.authorizedOperations.get(this.operation(meta));
    if (lease && lease.expires > Date.now() && lease.sha256 === meta.sha256 && lease.size === meta.size && lease.fileName === meta.fileName && lease.folder === meta.folder) return true;
    return this.batchCovers(meta);
  }
  // Accepting a batch accepts only as many files and bytes as the request showed.
  batchCovers(meta) {
    const batch = this.authorizedBatches.get(batchKey(meta));
    if (!batch || batch.expires <= Date.now()) return false;
    const known = batch.files.get(this.operation(meta));
    if (known !== undefined) return known === batchEntry(meta);
    return batch.files.size < batch.count && batch.used + meta.size <= batch.size;
  }
  authorizeBatch(meta) {
    for (const [key, batch] of this.authorizedBatches) if (batch.expires <= Date.now()) this.authorizedBatches.delete(key);
    if (this.authorizedBatches.size >= 100) this.authorizedBatches.delete(this.authorizedBatches.keys().next().value);
    this.authorizedBatches.set(batchKey(meta), { expires: Date.now() + BATCH_TTL_MS, count: meta.batch.count, size: meta.batch.size, used: 0, files: new Map() });
  }
  rememberAuthorization(meta) {
    for (const [key, item] of this.authorizedOperations) if (item.expires <= Date.now()) this.authorizedOperations.delete(key);
    if (this.batchCovers(meta)) {
      const batch = this.authorizedBatches.get(batchKey(meta));
      batch.expires = Date.now() + BATCH_TTL_MS;
      if (!batch.files.has(this.operation(meta))) { batch.files.set(this.operation(meta), batchEntry(meta)); batch.used += meta.size; }
      return;
    }
    if (this.authorized(meta)) return;
    if (this.authorizedOperations.size >= 500) this.authorizedOperations.delete(this.authorizedOperations.keys().next().value);
    this.authorizedOperations.set(this.operation(meta), { expires: Date.now() + 15 * 60000, sha256: meta.sha256, size: meta.size, fileName: meta.fileName, folder: meta.folder });
  }
  decideIncoming(id, accept) {
    const meta = this.approvals.requests.get(id)?.meta;
    this.approvals.decide(id, accept);
    if (meta?.batch && accept) this.authorizeBatch(meta);
    if (meta?.batch && !accept) this.denyOperation(meta.senderId, `batch:${meta.batch.id}`);
    if (meta && !accept) this.denyOperation(meta.senderId, meta.operationId || meta.transferId);
  }
  denyOperation(id, operationId) {
    const key = `${id}:${operationId}`; this.authorizedOperations.delete(key);
    if (this.deniedOperations.size >= 500) this.deniedOperations.delete(this.deniedOperations.keys().next().value);
    this.deniedOperations.set(key, Date.now() + 900000);
  }
  denied(meta) {
    return [this.operation(meta), ...(meta.batch ? [`${meta.senderId}:batch:${meta.batch.id}`] : [])].some((key) => (this.deniedOperations.get(key) || 0) > Date.now());
  }
  // The verified beginning of an interrupted file, kept so a retry can continue from it.
  findPartial(meta) {
    const item = this.store.transfers.find((entry) => entry.direction === "receive" && entry.partialPath && entry.status !== "completed" && !this.receiveJobs.has(entry.id)
      && entry.deviceId === meta.senderId && entry.operationId === (meta.operationId || meta.transferId) && entry.sha256 === meta.sha256 && entry.size === meta.size
      && entry.requestedName === meta.fileName && (entry.folder || "") === meta.folder && entry.receivingDirectory === this.store.settings.downloadDirectory);
    if (!item) return null;
    try { return { item, bytes: Math.floor(Math.min(fs.statSync(item.partialPath).size, meta.size) / CHUNK_SIZE) * CHUNK_SIZE }; }
    catch { return null; }
  }
  completedOperation(meta) {
    const previous = this.store.transfers.find((item) => item.direction === "receive" && item.status === "completed" && item.deviceId === meta.senderId && (item.operationId || item.id) === (meta.operationId || meta.transferId));
    if (!previous) return false;
    if (previous.sha256 !== meta.sha256 || previous.size !== meta.size || (previous.requestedName && previous.requestedName !== meta.fileName)) throw new Error("Operation metadata changed");
    return true;
  }

  async runSend(transfer, discovered, trusted) {
    this.update(transfer, { status: "scanning" });
    const securityScan = await this.scanner.inspect(transfer.sha256, transfer.sourcePath, { signal: transfer.scanAbort.signal });
    this.update(transfer, { status: "connecting", securityScan });
    const ephemeral = createEphemeralExchange();
    const salt = crypto.randomBytes(32);
    const noncePrefix = crypto.randomBytes(8);
    const wireId = transfer.wireId;
    const key = deriveTransferKey(ephemeral.privateKey, trusted.exchangePublicKey, salt, wireId);
    const meta = {
      version: 2,
      transferId: wireId,
      operationId: transfer.operationId,
      senderId: this.store.identity.deviceId,
      recipientId: trusted.deviceId,
      size: transfer.size,
      fileInfo: sealFileInfo(key, wireId, { fileName: transfer.fileName, sha256: transfer.sha256, ...(transfer.folder ? { folder: transfer.folder } : {}), ...(transfer.batch ? { batch: transfer.batch } : {}) }),
      timestamp: Date.now(),
      chunkSize: CHUNK_SIZE,
      ephemeralPublicKey: ephemeral.publicKey,
      salt: salt.toString("base64url"),
      noncePrefix: noncePrefix.toString("base64url"),
    };
    const signature = signObject(meta, this.store.identity.signingPrivateKey);
    await this.waitIfPaused(transfer);
    const prepared = await this.prepareOutgoing(transfer, discovered, meta, signature);
    if (prepared.status === "completed") {
      if (!prepared.ok || prepared.transferId !== wireId || !timingSafeStringEqual(prepared.receipt || "", transferReceipt(key, { ...meta, sha256: transfer.sha256 }))) throw new Error("Peer completion receipt could not be authenticated");
      this.assertTrusted(transfer.deviceId, trusted); this.update(transfer, { status: "completed", error: null, progress: 100, bytesTransferred: transfer.size }, true); this.active.delete(transfer.id); return;
    }
    let remote = this.remoteLimits.get(transfer.deviceId);
    if (!remote) { remote = { rate: 0 }; remote.limiter = new BandwidthLimiter(() => remote.rate); this.remoteLimits.set(transfer.deviceId, remote); }
    remote.rate = Number.isSafeInteger(prepared.downloadLimitKBps) && prepared.downloadLimitKBps >= 0 && prepared.downloadLimitKBps <= 1048576 ? prepared.downloadLimitKBps * 1024 : 0;
    const offered = prepared.resumeOffset;
    const offset = !transfer.noResume && Number.isSafeInteger(offered) && offered > 0 && offered <= transfer.size && offered % CHUNK_SIZE === 0 ? offered : 0;
    const responsePromise = new Promise((resolve, reject) => {
      const request = http.request({
        host: discovered.address,
        port: discovered.port,
        path: "/peer/transfers",
        method: "POST",
        headers: {
          "Content-Type": "application/vnd.dropsync.encrypted-stream",
          "Content-Length": expectedWireSize(transfer.size - offset),
          ...(offset ? { "X-DropSync-Offset": String(offset) } : {}),
          "X-DropSync-Meta": Buffer.from(JSON.stringify(meta)).toString("base64url"),
          "X-DropSync-Signature": signature,
        },
        timeout: 180_000,
      }, (response) => {
        const chunks = [];
        let responseSize = 0;
        response.on("data", (chunk) => {
          responseSize += chunk.length;
          if (responseSize <= 64 * 1024) chunks.push(chunk);
          else response.destroy(new Error("Peer response too large"));
        });
        response.on("error", reject);
        response.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          if (response.statusCode >= 200 && response.statusCode < 300) resolve(text);
          else reject(new Error(`Peer rejected transfer (${response.statusCode}): ${text.slice(0, 200)}`));
        });
      });
      transfer.request = request;
      request.on("timeout", () => request.destroy(new Error("Peer connection timed out")));
      request.on("error", reject);
    });
    responsePromise.catch(() => {});

    transfer.bytesTransferred = offset;
    this.update(transfer, { status: "sending", resumedFrom: offset, error: null });
    // The frame number is the position in the file, so encryption binds a resumed part to its place.
    let counter = offset / CHUNK_SIZE;
    for await (const chunk of fs.createReadStream(transfer.sourcePath, { highWaterMark: CHUNK_SIZE, start: offset })) {
      await this.waitIfPaused(transfer);
      this.assertTrusted(transfer.deviceId, trusted);
      const frame = encryptChunk(key, noncePrefix, wireId, counter, chunk);
      for (let offset = 0; offset < frame.length; offset += 4096) {
        const part = frame.subarray(offset, offset + 4096);
        await this.uploadLimit.consume(part.length, () => { this.assertTrusted(transfer.deviceId, trusted); if (transfer.cancelled) throw new Error("Transfer cancelled"); });
        await remote.limiter.consume(part.length, () => { if (transfer.cancelled) throw new Error("Transfer cancelled"); });
        if (!transfer.request.write(part)) await once(transfer.request, "drain");
      }
      counter += 1;
      transfer.bytesTransferred += chunk.length;
      const progress = transfer.size ? Math.min(100, Math.round(transfer.bytesTransferred / transfer.size * 1000) / 10) : 100;
      this.update(transfer, { progress });
    }
    transfer.request.end();
    const receipt = JSON.parse(await responsePromise);
    this.assertTrusted(transfer.deviceId, trusted);
    if (!receipt.ok || receipt.transferId !== wireId || !timingSafeStringEqual(receipt.receipt || "", transferReceipt(key, { ...meta, sha256: transfer.sha256 }))) throw new Error("Peer completion receipt could not be authenticated");
    this.update(transfer, { status: "completed", error: null, progress: 100, bytesTransferred: transfer.size }, true);
    this.active.delete(transfer.id);
  }

  control(id, action, replacement = false) {
    if (!this.active.has(id) && action === "cancel" && ["pending", "accepted"].includes(this.approvals.requests.get(id)?.status)) {
      this.decideIncoming(id, false);
      return this.store.transfers.find((item) => item.id === id);
    }
    const transfer = this.active.get(id);
    if (!transfer) throw new Error("Active transfer not found");
    if (action === "pause" && transfer.direction === "send") {
      transfer.paused = true;
      this.update(transfer, { status: "paused" });
    } else if (action === "resume" && transfer.direction === "send") {
      transfer.paused = false;
      this.update(transfer, { status: transfer.hasSlot ? "sending" : "queued" });
      transfer.waiters.splice(0).forEach((resolve) => resolve());
    } else if (action === "cancel") {
      if (transfer.direction === "receive" && !replacement) this.denyOperation(transfer.deviceId, transfer.operationId || transfer.id);
      transfer.superseded = replacement;
      transfer.cancelled = true;
      transfer.scanAbort?.abort();
      transfer.paused = false;
      transfer.waiters.splice(0).forEach((resolve) => resolve());
      transfer.request?.destroy(new Error("Transfer cancelled"));
      this.update(transfer, { status: "cancelled", error: null }, true);
      this.active.delete(id);
      this.releaseSlot(transfer);
    } else {
      throw new Error("Unsupported transfer action");
    }
    return publicTransfer(transfer);
  }

  async prepareOutgoing(transfer, peer, meta, signature) {
    let deadline = Date.now() + 180_000;
    while (true) {
      await this.waitIfPaused(transfer);
      this.assertTrusted(transfer.deviceId, peer);
      const result = await new Promise((resolve, reject) => {
        const request = http.request({ host: peer.address, port: peer.port, path: "/peer/transfers/prepare", method: "POST",
          headers: { "Content-Length": 0, "X-DropSync-Meta": Buffer.from(JSON.stringify(meta)).toString("base64url"), "X-DropSync-Signature": signature }, timeout: 180000 }, (response) => {
          let body = "";
          response.on("data", (chunk) => { body += chunk; if (body.length > 65_536) response.destroy(new Error("Peer response too large")); });
          response.on("error", reject);
          response.on("end", () => {
            try {
              const value = JSON.parse(body);
              if (response.statusCode >= 400) reject(new Error(value.error || "Incoming transfer declined"));
              else resolve(value);
            } catch (error) { reject(error); }
          });
        });
        transfer.request = request;
        request.on("error", reject);
        request.on("timeout", () => request.destroy(new Error("Peer connection timed out")));
        request.end();
      });
      if (["accepted", "completed"].includes(result.status)) return result;
      if (result.busy === true) deadline = Date.now() + 180_000;
      if (result.status !== "pending" || Date.now() > deadline) throw new Error("Incoming request expired or was declined");
      this.update(transfer, { status: result.busy === true ? "connecting" : "awaiting-acceptance" });
      await new Promise((resolve) => setTimeout(resolve, 800));
    }
  }

  parseMeta(req, preflight = false) {
    const encoded = req.headers["x-dropsync-meta"];
    const signature = req.headers["x-dropsync-signature"];
    if (typeof encoded !== "string" || encoded.length > 12_000 || typeof signature !== "string") throw new Error("Missing transfer authentication");
    let meta;
    try { meta = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")); } catch { throw new Error("Invalid transfer metadata"); }
    if (meta.version !== 2 || typeof meta.transferId !== "string" || !/^[0-9a-f-]{36}$/i.test(meta.transferId)) throw new Error("DropSync transfer v2 is required. Update both devices.");
    if (meta.operationId !== undefined && (typeof meta.operationId !== "string" || !/^[a-f0-9-]{36}$/i.test(meta.operationId))) throw new Error("Invalid operation identity");
    if (meta.recipientId !== this.store.identity.deviceId) throw new Error("Transfer is for another device");
    if (!Number.isSafeInteger(meta.size) || meta.size < 0 || meta.size > this.store.settings.maxIncomingFileBytes) throw new Error("File size is not allowed");
    if (meta.chunkSize !== CHUNK_SIZE) throw new Error("Invalid transfer integrity data");
    if (!Number.isFinite(meta.timestamp) || Math.abs(Date.now() - meta.timestamp) > 5 * 60 * 1000) throw new Error("Transfer request expired");
    if (this.seenTransferIds.has(meta.transferId)) throw new Error("Duplicate transfer request");
    const trusted = this.store.getTrustedDevice(meta.senderId);
    if (!trusted || !this.store.peerAllowed(meta.senderId)) throw new Error("Sender is not paired or allowed by policy");
    if (this.store.settings.receivingEnabled === false) throw new Error("Receiving is disabled on this device");
    if (!verifyObject(meta, signature, trusted.signingPublicKey)) throw new Error("Invalid transfer signature");
    if (trusted.incoming === "block") throw new Error("This device does not accept files from you");
    if (Buffer.from(meta.salt || "", "base64url").length !== 32 || Buffer.from(meta.noncePrefix || "", "base64url").length !== 8
      || crypto.createPublicKey(meta.ephemeralPublicKey).asymmetricKeyType !== "x25519") throw new Error("Invalid encryption parameters");
    const key = deriveTransferKey(this.store.identity.exchangePrivateKey, meta.ephemeralPublicKey, Buffer.from(meta.salt, "base64url"), meta.transferId);
    const info = openFileInfo(key, meta.transferId, meta.fileInfo);
    if (typeof info.fileName !== "string" || !info.fileName.trim() || info.fileName.length > 500 || !/^[a-f0-9]{64}$/.test(info.sha256)) throw new Error("Invalid private file metadata");
    meta = { ...meta, fileName: enforceIncomingPolicy(info.fileName, this.store.settings), folder: enforceIncomingFolder(info.folder, this.store.settings), sha256: info.sha256 };
    if (info.batch) {
      const { id, count, size } = info.batch;
      if (!/^[a-f0-9-]{36}$/i.test(id || "") || !Number.isInteger(count) || count < 2 || count > MAX_BATCH_FILES || !Number.isSafeInteger(size) || size < meta.size) throw new Error("Invalid private file metadata");
      meta.batch = { id, count, size };
    }
    const offset = preflight ? 0 : Number(req.headers["x-dropsync-offset"] || 0);
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > meta.size || offset % CHUNK_SIZE) throw new Error("Invalid resume point");
    const contentLength = Number(req.headers["content-length"]);
    if (!preflight && (!Number.isSafeInteger(contentLength) || contentLength !== expectedWireSize(meta.size - offset, meta.chunkSize))) throw new Error("Invalid encrypted stream size");
    return { meta, trusted, offset };
  }

  // An accepted sender gets its place now, so two senders cannot be promised the same one.
  reservePlace(id) {
    for (const [key, expires] of this.reservedPlaces) if (expires <= Date.now()) this.reservedPlaces.delete(key);
    if (this.reservedPlaces.has(id)) return true;
    if (this.receivingIds.size + this.reservedPlaces.size >= this.store.settings.maxConcurrentIncoming) return false;
    this.reservedPlaces.set(id, Date.now() + 10_000);
    return true;
  }

  async prepareIncoming(req, res) {
    try {
      const { meta, trusted } = this.parseMeta(req, true);
      if (this.denied(meta)) throw new Error("Incoming transfer was declined");
      await this.scanner.inspect(meta.sha256);
      this.assertTrusted(meta.senderId, trusted);
      if (this.completedOperation(meta)) {
        const key = deriveTransferKey(this.store.identity.exchangePrivateKey, meta.ephemeralPublicKey, Buffer.from(meta.salt, "base64url"), meta.transferId);
        res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify({ status: "completed", ok: true, transferId: meta.transferId, receipt: transferReceipt(key, meta) })); return;
      }
      const item = this.approvals.ensure(meta, trusted, this.authorized(meta));
      let status = item.status, busy = false, resumeOffset = 0;
      if (status === "accepted") {
        this.rememberAuthorization(meta);
        const stale = [...this.receiveJobs.values()].filter((job) => job.deviceId === meta.senderId && job.operationId === (meta.operationId || meta.transferId) && job.id !== meta.transferId);
        for (const job of stale) if (this.active.has(job.id)) this.control(job.id, "cancel", true);
        // The sender asks again shortly: first the old connection must finish writing, or a place must become free.
        if (stale.length || !this.reservePlace(meta.transferId)) { status = "pending"; busy = true; if (item.timer) this.approvals.keepAccepted(item); }
        else resumeOffset = this.findPartial(meta)?.bytes || 0;
      }
      const rejected = ["rejected", "expired"].includes(item.status);
      res.writeHead(rejected ? 403 : 200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(rejected ? { error: item.status === "expired" ? "Incoming request expired" : "Incoming transfer declined" }
        : { status, ...(busy ? { busy } : {}), ...(resumeOffset ? { resumeOffset } : {}), transferId: meta.transferId, expiresAt: item.expiresAt, downloadLimitKBps: this.store.settings.downloadLimitKBps }));
    } catch (error) { res.writeHead(401, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: error.message })); }
  }

  async receive(req, res) {
    let parsed;
    try { parsed = this.parseMeta(req); } catch (error) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: error.message }));
      return;
    }
    const { meta, trusted, offset } = parsed;
    this.reservedPlaces.delete(meta.transferId);
    if (this.receivingIds.size >= this.store.settings.maxConcurrentIncoming) { res.writeHead(429, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: "Too many active incoming transfers" })); return; }
    if (this.receivingIds.has(meta.transferId)) { res.writeHead(409); res.end(); return; }
    this.receivingIds.add(meta.transferId);
    try {
      req.pause();
      const item = this.approvals.ensure(meta, trusted, this.authorized(meta));
      const decision = await this.approvals.wait(item, req);
      this.assertTrusted(meta.senderId, trusted);
      enforceIncomingPolicy(meta.fileName, this.store.settings);
      if (decision !== "accepted" || req.aborted) {
        res.writeHead(403, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: "Incoming transfer declined or expired" }));
        this.receivingIds.delete(meta.transferId); return;
      }
    } catch (error) {
      this.receivingIds.delete(meta.transferId);
      res.writeHead(400, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: error.message })); return;
    }
    this.approvals.finish(meta.transferId);
    this.rememberAuthorization(meta);
    this.seenTransferIds.set(meta.transferId, Date.now());
    for (const [id, timestamp] of this.seenTransferIds) {
      if (Date.now() - timestamp > 10 * 60 * 1000) this.seenTransferIds.delete(id);
    }

    const targetDirectory = path.join(this.store.settings.downloadDirectory, ...meta.folder.split("/").filter(Boolean));
    let targetPath = uniquePath(targetDirectory, meta.fileName);
    let partPath = path.join(this.store.settings.downloadDirectory, `.dropsync-${this.store.identity.deviceId}-${meta.transferId}.part`);
    const transfer = {
      id: meta.transferId,
      direction: "receive",
      deviceId: meta.senderId,
      deviceName: trusted.name,
      fileName: path.basename(targetPath),
      folder: meta.folder,
      size: meta.size,
      sha256: meta.sha256,
      operationId: meta.operationId || meta.transferId,
      requestedName: meta.fileName,
      bytesTransferred: 0,
      progress: 0,
      status: "receiving",
      encrypted: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      paused: false,
      cancelled: false,
      waiters: [],
      request: req,
      targetPath,
      partialPath: partPath,
      receivingDirectory: this.store.settings.downloadDirectory,
      scanAbort: new AbortController(),
    };
    const partial = this.findPartial(meta);
    this.active.set(transfer.id, transfer);
    this.receiveJobs.set(transfer.id, transfer);
    this.emit(transfer);

    const salt = Buffer.from(meta.salt, "base64url");
    const noncePrefix = Buffer.from(meta.noncePrefix, "base64url");
    let key;
    try {
      if (salt.length !== 32 || noncePrefix.length !== 8) throw new Error("Invalid encryption parameters");
      key = deriveTransferKey(this.store.identity.exchangePrivateKey, meta.ephemeralPublicKey, salt, meta.transferId);
    } catch (error) {
      this.update(transfer, { status: "failed", error: "Key agreement failed" }, true);
      this.active.delete(transfer.id); this.receiveJobs.delete(transfer.id);
      this.receivingIds.delete(transfer.id);
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: error.message }));
      return;
    }

    const hash = crypto.createHash("sha256");
    let descriptor;
    try {
      const space = fs.statfsSync(this.store.settings.downloadDirectory);
      if (Number(space.bavail) * Number(space.bsize) < meta.size - offset + 64 * 1024 * 1024) throw new Error("Not enough free space");
      if (offset) {
        if (!partial || partial.bytes < offset) throw Object.assign(new Error("Resume point is unavailable"), { statusCode: 409 });
        fs.renameSync(partial.item.partialPath, partPath);
        this.store.updateTransfer(partial.item.id, { partialPath: null });
        fs.truncateSync(partPath, offset);
        req.setTimeout?.(0);
        for await (const chunk of fs.createReadStream(partPath)) hash.update(chunk);
        transfer.bytesTransferred = offset;
        transfer.resumedFrom = offset;
        descriptor = fs.openSync(partPath, "r+");
      } else {
        if (partial) this.store.discardPartial(partial.item);
        descriptor = fs.openSync(partPath, "wx", 0o600);
      }
    } catch (error) {
      try { fs.unlinkSync(partPath); } catch { /* nothing to clean */ }
      transfer.partialPath = null;
      this.update(transfer, { status: "failed", error: error.statusCode ? error.message : "Could not create a file in the download folder" }, true);
      this.active.delete(transfer.id); this.receiveJobs.delete(transfer.id); this.receivingIds.delete(transfer.id);
      if (error.statusCode) { res.writeHead(error.statusCode, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: error.message })); return; }
      res.writeHead(500, { "Content-Type": "application/json" }); res.end(JSON.stringify({ error: "Could not create a file in the download folder" })); return;
    }
    const output = fs.createWriteStream(partPath, { fd: descriptor, autoClose: true, start: offset });
    let writeFailed = false, streaming = true;
    output.on("error", (error) => { writeFailed = true; req.destroy(error); });
    let pending = Buffer.alloc(0);
    let expectedCounter = offset / CHUNK_SIZE;
    try {
      for await (const networkChunk of req) {
        this.assertTrusted(meta.senderId, trusted);
        req.setTimeout?.(0);
        await this.downloadLimit.consume(networkChunk.length, () => { this.assertTrusted(meta.senderId, trusted); if (transfer.cancelled) throw new Error("Transfer cancelled"); });
        req.setTimeout?.(120_000);
        if (transfer.cancelled) throw new Error("Transfer cancelled");
        pending = pending.length ? Buffer.concat([pending, networkChunk]) : networkChunk;
        while (pending.length >= 8) {
          const encryptedLength = pending.readUInt32BE(4);
          if (encryptedLength > CHUNK_SIZE) throw new Error("Encrypted frame is too large");
          const frameLength = 8 + encryptedLength + 16;
          if (pending.length < frameLength) break;
          const frame = pending.subarray(0, frameLength);
          pending = pending.subarray(frameLength);
          const { counter, plaintext } = decryptChunk(key, noncePrefix, meta.transferId, frame);
          if (counter !== expectedCounter) throw Object.assign(new Error("Encrypted frame sequence is invalid"), { corrupt: true });
          expectedCounter += 1;
          transfer.bytesTransferred += plaintext.length;
          if (transfer.bytesTransferred > meta.size) throw new Error("Received more data than declared");
          hash.update(plaintext);
          if (!output.write(plaintext)) await once(output, "drain");
          const progress = meta.size ? Math.min(100, Math.round(transfer.bytesTransferred / meta.size * 1000) / 10) : 100;
          this.update(transfer, { progress });
        }
      }
      if (pending.length || transfer.bytesTransferred !== meta.size) throw new Error("Encrypted stream ended unexpectedly");
      streaming = false;
      output.end();
      await once(output, "finish");
      if (!output.closed) await once(output, "close");
      if (hash.digest("hex") !== meta.sha256) throw new Error("File integrity verification failed");
      this.update(transfer, { status: "scanning" });
      const securityScan = await this.scanner.inspect(meta.sha256, partPath, { signal: transfer.scanAbort.signal });
      if (transfer.cancelled) throw new Error("Transfer cancelled");
      this.assertTrusted(meta.senderId, trusted);
      enforceIncomingPolicy(meta.fileName, this.store.settings);
      fs.mkdirSync(targetDirectory, { recursive: true });
      // Atomic no-replace publication. rename() can overwrite an existing file on Unix.
      while (true) {
        try { publishWithoutReplacing(partPath, targetPath); break; }
        catch (error) {
          if (error.code !== "EEXIST") throw error;
          targetPath = uniquePath(targetDirectory, meta.fileName);
        }
      }
      fs.unlinkSync(partPath);
      transfer.partialPath = null;
      const safety = markReceivedFile(targetPath);
      this.update(transfer, { status: "completed", progress: 100, fileName: path.basename(targetPath), savedPath: targetPath, safety, securityScan }, true);
      this.active.delete(transfer.id);
      res.writeHead(201, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: true, transferId: transfer.id, receipt: transferReceipt(key, meta) }));
    } catch (error) {
      // Only a lost connection keeps the received part. Anything else starts again from zero.
      const connectionLost = streaming && !writeFailed && !error.corrupt && (transfer.superseded || (!transfer.cancelled && (req.aborted || req.destroyed || /ended unexpectedly|aborted/.test(error.message))));
      let kept = false;
      if (connectionLost && this.stillTrusted(meta.senderId, trusted)) {
        output.end();
        if (!output.closed) await once(output, "close").catch(() => {});
        try { kept = fs.statSync(partPath).size >= CHUNK_SIZE; } catch { /* the folder is gone */ }
      }
      if (!kept) {
        output.destroy();
        if (!output.closed) await once(output, "close").catch(() => {});
        try { fs.unlinkSync(partPath); } catch { /* nothing to clean */ }
        transfer.partialPath = null;
      }
      const message = kept ? "Connection interrupted. The received part is kept for 24 hours, so a retry continues from there." : error.message;
      this.update(transfer, { status: transfer.cancelled ? "cancelled" : "failed", error: message }, true);
      this.active.delete(transfer.id);
      if (!res.headersSent) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "Transfer was interrupted or blocked. Check the receiving device for details." }));
      } else res.destroy();
    } finally {
      this.receiveJobs.delete(transfer.id);
      this.receivingIds.delete(transfer.id);
      this.approvals.finish(transfer.id);
    }
  }
}

function batchEntry(meta) { return `${meta.sha256}:${meta.size}:${meta.folder}/${meta.fileName}`; }

function publishWithoutReplacing(source, target) {
  try { fs.linkSync(source, target); }
  catch (error) {
    // FAT, exFAT and some network folders have no hard links. An exclusive copy
    // still never replaces an existing file; it only takes longer.
    if (!["EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS", "EXDEV", "EMLINK", "EISDIR", "EINVAL", "UNKNOWN"].includes(error.code)) throw error;
    try { fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL); }
    catch (copyError) {
      if (copyError.code !== "EEXIST") try { fs.unlinkSync(target); } catch { /* nothing was written */ }
      throw copyError;
    }
  }
}

module.exports = { TransferManager, MAX_BATCH_FILES, publishWithoutReplacing, expectedWireSize, publicTransfer };
