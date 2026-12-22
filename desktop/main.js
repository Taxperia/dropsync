"use strict";
const { app, BrowserWindow, dialog, shell, utilityProcess, safeStorage, Tray, Menu, Notification, powerSaveBlocker, nativeImage } = require("electron");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const { DesktopUpdater } = require("./updater");
const { unlockDesktopVault } = require("./vault");
const { DesktopIntegration, sentPaths } = require("./integration");
const { translate } = require("../i18n");
const { dataDirectory } = require("../src/data-directory");

let service;
let mainWindow;
let shuttingDown = false;
let tray;
let keepRunning = true;
let sleepBlocker;
let clipboardEnabled = false;
let language = "System";
let pageReady = false;
let sendPaths = [];
let sendTimer;
const incomingNotices = new Map();
const say = (text) => language === "Türkçe" || (language !== "English" && /^tr\b/i.test(app.getLocale())) ? translate(text) : text;
function showWindow() { if (!mainWindow) return; if (mainWindow.isMinimized()) mainWindow.restore(); mainWindow.show(); mainWindow.focus(); }
function buildTrayMenu() {
  if (!tray) return;
  tray.setToolTip(`DropSync · ${say("paired device sharing")}`);
  tray.setContextMenu(Menu.buildFromTemplate([{ label: say("Open DropSync"), click: showWindow }, { type: "separator" }, { label: say("Quit DropSync"), click: () => { shuttingDown = true; app.quit(); } }]));
}
// Explorer starts the program once per selected file; they are collected into one send.
function queueSend(paths) {
  if (!paths.length) return;
  sendPaths.push(...paths);
  clearTimeout(sendTimer);
  sendTimer = setTimeout(async () => {
    for (let i = 0; i < 100 && !pageReady; i++) await new Promise((resolve) => setTimeout(resolve, 200));
    if (!pageReady) return;
    // The send window opens from an event, so the page must be listening first.
    for (let i = 0; i < 50; i++) {
      if (await mainWindow.webContents.executeJavaScript("runtimeState.eventSource?.readyState === 1").catch(() => false)) break;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    showWindow();
    service.postMessage({ type: "import-paths", paths: sendPaths.splice(0, 500) });
  }, 700);
}
function showNotification(message) {
  if (smokeTest || !Notification.isSupported()) return;
  const incoming = message.kind === "incoming" && message.transferId;
  const notification = new Notification({
    title: say(message.title), body: say(message.body),
    ...(incoming ? { actions: [{ type: "button", text: say("Accept") }, { type: "button", text: say("Decline") }], timeoutType: "never" } : {}),
  });
  notification.on("click", showWindow);
  if (incoming) {
    notification.on("action", (event, index) => {
      const chosen = event?.actionIndex ?? index;
      if (chosen !== 0 && chosen !== 1) return showWindow();
      service.postMessage({ type: "incoming-decision", id: message.transferId, accept: chosen === 0 });
    });
    notification.on("failed", showWindow);
    incomingNotices.set(message.transferId, notification);
  }
  notification.show();
}
function trayIcon() {
  // Platform-neutral bitmap: two sharing arrows, drawn through Electron's image API.
  const size = 32, pixels = Buffer.alloc(size * size * 4);
  const draw = (x, y) => { const at = (y * size + x) * 4; pixels[at] = 174; pixels[at + 1] = 201; pixels[at + 2] = 79; pixels[at + 3] = 255; };
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if ((y >= 8 && y <= 11 && x >= 6 && x <= 25) || (x >= 20 && x <= 26 && Math.abs(y - 10) <= x - 19)
      || (y >= 20 && y <= 23 && x >= 6 && x <= 25) || (x >= 5 && x <= 11 && Math.abs(y - 22) <= 12 - x)) draw(x, y);
  }
  const icon = nativeImage.createFromBitmap(pixels, { width: size, height: size, scaleFactor: 2 });
  if (process.platform === "darwin") icon.setTemplateImage(true); return icon;
}
function reservePortCheck(port) {
  return new Promise((resolve, reject) => {
    const server = require("node:net").createServer();
    server.once("error", () => reject(new Error("Another service is using the DropSync port. Quit the existing DropSync service before upgrading; local files were preserved.")));
    server.listen({ host: "127.0.0.1", port }, () => server.close(resolve));
  });
}
const smokeTest = process.argv.includes("--smoke-test");
if (process.env.DROPSYNC_DESKTOP_PROFILE) app.setPath("userData", path.resolve(process.env.DROPSYNC_DESKTOP_PROFILE));
function smokeLog(value) {
  if (!smokeTest) return;
  fs.appendFileSync(path.join(app.getPath("userData"), "smoke.log"), `${value}\n`);
}
smokeLog("main started");
if (smokeTest) app.commandLine.appendSwitch("lang", "en-US");
if (process.platform === "win32") app.setAppUserModelId("com.dropsync.desktop");
if (!app.requestSingleInstanceLock({ send: sentPaths(process.argv), hidden: process.argv.includes("--hidden") })) app.quit();
else {
  app.on("second-instance", (_event, _argv, _directory, data) => {
    if (Array.isArray(data?.send) && data.send.length) queueSend(data.send.filter((item) => typeof item === "string"));
    else if (!data?.hidden) showWindow();
  });
  queueSend(sentPaths(process.argv));
  app.whenReady().then(async () => {
    const port = Number(process.env.DROPSYNC_PORT || 47821);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid DropSync port");
    await reservePortCheck(port);
    const directory = dataDirectory();
    const windowKey = crypto.randomBytes(32).toString("base64url");
    const localRequest = { headers: { "X-DropSync-Window": windowKey } };
    const unlocked = await unlockDesktopVault(directory, safeStorage);
    const updater = new DesktopUpdater({ app, shell });
    const integration = new DesktopIntegration({ app, shell, label: () => say("Send with DropSync") });
    if (!smokeTest) updater.start();
    smokeLog("app ready");
    delete process.env.DROPSYNC_VAULT_PASSPHRASE;
    // Same machine-local data directory as the CLI, so upgrading preserves history.
    // Windows ignores case in these names: without SYSTEMROOT the service cannot open the network.
    service = utilityProcess.fork(path.join(__dirname, "service.js"), [], {
      env: { ...Object.fromEntries(Object.entries(process.env).filter(([key]) => /^(DROPSYNC_|PATH$|Path$|SystemRoot$|WINDIR$|COMSPEC$|TEMP$|TMP$|HOME$|USERPROFILE$|LOCALAPPDATA$|APPDATA$|XDG_|LANG$|LC_|DBUS_SESSION_BUS_ADDRESS$)/i.test(key))), DROPSYNC_PORT: String(port) }, stdio: "pipe", serviceName: "DropSync encrypted transfer service",
    });
    let startupError = "";
    service.stdout?.on("data", (data) => smokeLog(data.toString()));
    service.stderr?.on("data", (data) => { startupError = (startupError + data.toString()).slice(-2000); smokeLog(data.toString()); });
    service.on("spawn", () => { service.postMessage({ type: "vault-unlock", directory, key: unlocked.key, provider: unlocked.provider, windowKey }); unlocked.key.fill(0); smokeLog("service spawned"); });
    service.on("message", (message) => {
      smokeLog(`service message ${JSON.stringify(message)}`);
      if (message.type === "runtime-state") {
        keepRunning = message.keepRunning !== false;
        clipboardEnabled = message.clipboardEnabled === true;
        if (typeof message.language === "string" && message.language !== language) { language = message.language; buildTrayMenu(); }
        if ((message.active > 0 || message.keepAwake) && sleepBlocker === undefined) sleepBlocker = powerSaveBlocker.start("prevent-app-suspension");
        else if (!message.active && !message.keepAwake && sleepBlocker !== undefined) { powerSaveBlocker.stop(sleepBlocker); sleepBlocker = undefined; }
        return;
      }
      if (message.type === "notification") {
        showNotification(message);
        return;
      }
      if (message.type === "incoming-ids") {
        for (const [id, notification] of incomingNotices) if (!message.ids.includes(id)) { incomingNotices.delete(id); notification.close(); }
        return;
      }
      if (message.type === "integration") {
        integration.request(message.change).then(
          (result) => service.postMessage({ type: "integration-result", requestId: message.requestId, result }),
          (error) => service.postMessage({ type: "integration-result", requestId: message.requestId, error: error.message }));
        return;
      }
      if (message.type === "update-action") {
        updater.request(message.action, message.body).then(
          (result) => service.postMessage({ type: "update-result", requestId: message.requestId, result }),
          (error) => service.postMessage({ type: "update-result", requestId: message.requestId, error: error.message }));
        return;
      }
      if (message.type === "incoming-pending") {
        // A notification with Accept and Decline is enough; without one the window must ask.
        if (!smokeTest) setTimeout(() => {
          if (!mainWindow) return;
          if (!incomingNotices.size) showWindow();
          mainWindow.flashFrame(true);
        }, 400);
        return;
      }
      if (message.type === "file-action") {
        (async () => {
          try {
            if (message.action === "choose-directory") {
              if (smokeTest) { service.postMessage({ type: "file-action-result", requestId: message.requestId, result: { directory: null } }); return; }
              const selected = await dialog.showOpenDialog(mainWindow, { title: "Choose receiving folder", defaultPath: message.target, properties: ["openDirectory", "createDirectory"] });
              service.postMessage({ type: "file-action-result", requestId: message.requestId, result: { directory: selected.canceled ? null : selected.filePaths[0] } }); return;
            }
            if (!path.isAbsolute(message.target) || !fs.existsSync(message.target)) throw new Error("Saved file or folder no longer exists");
            if (smokeTest) smokeLog(`FILE_ACTION_OK ${message.action} ${path.basename(message.target)}`);
            else if (message.action === "show") shell.showItemInFolder(message.target);
            else if (["open", "folder"].includes(message.action)) {
              const error = await shell.openPath(message.target); if (error) throw new Error(error);
            } else throw new Error("Unknown file action");
            service.postMessage({ type: "file-action-result", requestId: message.requestId });
          } catch (error) { service.postMessage({ type: "file-action-result", requestId: message.requestId, error: error.message }); }
        })();
        return;
      }
      if (message.type !== "ready" || mainWindow) return;
      const origin = `http://127.0.0.1:${message.port}`;
      mainWindow = new BrowserWindow({
        width: 1380, height: 900, minWidth: 780, minHeight: 620,
        backgroundColor: "#131418", title: "DropSync", autoHideMenuBar: true,
        show: false, icon: path.join(__dirname, "icon.ico"),
        webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true },
      });
      if (!smokeTest) {
        tray = new Tray(trayIcon()); buildTrayMenu();
        tray.on("double-click", showWindow);
        mainWindow.on("close", (event) => { if (!shuttingDown && keepRunning) { event.preventDefault(); mainWindow.hide(); } });
      }
      mainWindow.webContents.session.webRequest.onBeforeSendHeaders({ urls: [`${origin}/api/*`] }, (details, callback) => {
        const own = details.webContentsId === mainWindow.webContents.id;
        callback({ requestHeaders: own ? { ...details.requestHeaders, ...localRequest.headers } : details.requestHeaders });
      });
      mainWindow.webContents.setUserAgent(mainWindow.webContents.getUserAgent() + ` DropSyncDesktop/${app.getVersion()}`);
      const openExternal = (value) => {
        try {
          const target = new URL(value);
          if (target.protocol === "https:") shell.openExternal(target.href);
        } catch { /* malformed link */ }
      };
      mainWindow.webContents.setWindowOpenHandler(({ url }) => { openExternal(url); return { action: "deny" }; });
      mainWindow.webContents.on("will-navigate", (event, url) => {
        if (new URL(url).origin !== origin) { event.preventDefault(); openExternal(url); }
      });
      mainWindow.webContents.session.setPermissionRequestHandler((contents, permission, callback, details) => {
        let local = false; try { local = details.isMainFrame && new URL(details.requestingUrl).origin === origin; } catch { }
        if (permission !== "clipboard-read" || contents !== mainWindow.webContents || !clipboardEnabled || !local || !mainWindow.isFocused()) return callback(false);
        contents.executeJavaScript("navigator.userActivation.isActive").then((active) => callback(active === true && clipboardEnabled && mainWindow.isFocused()), () => callback(false));
      });
      mainWindow.webContents.session.setPermissionCheckHandler(() => false);
      mainWindow.webContents.on("did-fail-load", (_event, code, description) => smokeLog(`load failed ${code} ${description}`));
      mainWindow.webContents.on("render-process-gone", (_event, details) => smokeLog(`renderer gone ${JSON.stringify(details)}`));
      mainWindow.once("ready-to-show", () => { if (!smokeTest && !process.argv.includes("--hidden")) mainWindow.show(); });
      mainWindow.webContents.once("did-finish-load", () => { pageReady = true; });
      if (smokeTest) mainWindow.webContents.once("did-finish-load", async () => {
        smokeLog("page loaded");
        try {
          if (!process.env.DROPSYNC_SMOKE_REOPEN) {
            let setup;
            for (let i = 0; i < 50; i++) {
              setup = await mainWindow.webContents.executeJavaScript("({ active: document.querySelector('[data-page=setup]')?.classList.contains('is-active'), ready: !document.querySelector('#setupFinish')?.disabled, name: document.querySelector('#setupDeviceName')?.value, directory: document.querySelector('#setupDownloadDirectory')?.value })");
              if (setup.ready) break;
              await new Promise((resolve) => setTimeout(resolve, 100));
            }
            if (!setup.active || !setup.ready || !setup.name || !setup.directory) throw new Error(`First launch must show a prefilled device setup form: ${JSON.stringify(setup)}`);
            await mainWindow.webContents.executeJavaScript("document.getAnimations().forEach(a => { if (Number.isFinite(a.effect.getComputedTiming().endTime)) a.finish(); })");
            if (process.env.DROPSYNC_SMOKE_SCREENSHOT) fs.writeFileSync(process.env.DROPSYNC_SMOKE_SCREENSHOT.replace(/\.png$/, "-setup.png"), (await mainWindow.webContents.capturePage()).toPNG());
            const chosen = await mainWindow.webContents.executeJavaScript("apiRequest('/api/storage/choose', { method: 'POST' })");
            if (chosen.directory !== null) throw new Error("Cancelling the folder picker must leave the receiving folder unchanged");
            await mainWindow.webContents.executeJavaScript("document.querySelector('#setupDeviceName').value = '   '; document.querySelector('#desktopSetupForm').requestSubmit()");
            const invalid = await mainWindow.webContents.executeJavaScript("({ error: document.querySelector('#setupStatus').textContent, complete: runtimeState.settings.ui['desktop-setup-complete'] })");
            if (!invalid.error || invalid.complete) throw new Error("Invalid setup must not be marked complete");
            const invalidFolder = path.join(directory, "setup-error.fixture"); fs.writeFileSync(invalidFolder, "synthetic");
            await mainWindow.webContents.executeJavaScript(`document.querySelector('#setupDeviceName').value = 'Smoke desktop'; document.querySelector('#setupDownloadDirectory').value = ${JSON.stringify(invalidFolder)}; document.querySelector('#desktopSetupForm').requestSubmit()`);
            for (let i = 0; i < 50; i++) {
              if (await mainWindow.webContents.executeJavaScript("!document.querySelector('#setupFinish').disabled")) break;
              await new Promise((resolve) => setTimeout(resolve, 100));
            }
            const failed = await mainWindow.webContents.executeJavaScript("({ error: document.querySelector('#setupStatus').textContent, complete: runtimeState.settings.ui['desktop-setup-complete'], active: document.querySelector('[data-page=setup]').classList.contains('is-active') })");
            if (!failed.error || failed.complete || !failed.active) throw new Error("A receiving-folder save failure must keep setup open and incomplete");
            await mainWindow.webContents.executeJavaScript(`document.querySelector('#setupDownloadDirectory').value = ${JSON.stringify(setup.directory)}`);
            await mainWindow.webContents.executeJavaScript("document.querySelector('#setupDeviceName').value = 'Smoke desktop'; document.querySelector('#desktopSetupForm').requestSubmit()");
            for (let i = 0; i < 50; i++) {
              if (await mainWindow.webContents.executeJavaScript("runtimeState.settings.ui['desktop-setup-complete'] === true")) break;
              await new Promise((resolve) => setTimeout(resolve, 100));
            }
            const saved = await fetch(`${origin}/api/bootstrap`, localRequest).then((response) => response.json());
            if (saved.settings.ui["desktop-setup-complete"] !== true || saved.settings.deviceName !== "Smoke desktop" || saved.settings.downloadDirectory !== setup.directory) throw new Error("Setup settings were not persisted");
            smokeLog("first-run setup verified: validation, folder cancellation, saved device name and receiving folder");
          }
          await mainWindow.webContents.executeJavaScript("localStorage.clear(); sessionStorage.clear()");
          await mainWindow.loadURL(`${origin}/index.html#dashboard`);
          await mainWindow.webContents.executeJavaScript("document.getAnimations().forEach(a => { if (Number.isFinite(a.effect.getComputedTiming().endTime)) a.finish(); })");
          let state;
          for (let i = 0; i < 50; i++) {
            state = await mainWindow.webContents.executeJavaScript("({ ready: typeof runtimeState !== 'undefined' && !runtimeState.unavailable && document.querySelector('.profile-name')?.textContent === runtimeState.self?.name && document.querySelector('#netChip')?.textContent.includes('Local LAN'), title: document.querySelector('#pageTitle')?.textContent, node: typeof window.require, process: typeof window.process })");
            if (state.ready && state.title === "Dashboard") break;
            await new Promise((resolve) => setTimeout(resolve, 200));
          }
          const preferences = mainWindow.webContents.getLastWebPreferences();
          if (!state.ready || state.title !== "Dashboard" || state.node !== "undefined" || state.process !== "undefined" || !preferences.sandbox || !preferences.contextIsolation || preferences.nodeIntegration) throw new Error(`Desktop smoke failed: ${JSON.stringify(state)}`);
          const resumed = await mainWindow.webContents.executeJavaScript("({ complete: runtimeState.settings.ui['desktop-setup-complete'], entry: document.documentElement.classList.contains('entry-screen') })");
          if (!resumed.complete || resumed.entry) throw new Error("Completed setup must not repeat after reopening or clearing web storage");
          const signedOut = await mainWindow.webContents.executeJavaScript("window.leaveDropSyncWorkspace(); location.hash = '#dashboard'; applyRoute(); ({ dashboard: document.querySelector('[data-page=dashboard]').classList.contains('is-active'), standalone: document.documentElement.classList.contains('entry-screen') })");
          if (!signedOut.dashboard || signedOut.standalone) throw new Error("Account sign-out must keep the local desktop workspace available");
          if (process.env.DROPSYNC_SMOKE_FILE_ID) {
            const id = process.env.DROPSYNC_SMOKE_FILE_ID;
            await mainWindow.webContents.executeJavaScript(`Promise.all(['open','show'].map(action => apiRequest('/api/received/${id}/' + action, {method:'POST'})))`);
            await mainWindow.webContents.executeJavaScript("apiRequest('/api/downloads/show', {method:'POST'})");
            smokeLog("received file actions verified via service IPC (shell launch suppressed in smoke)");
          }
          if (process.env.DROPSYNC_SMOKE_PEER_FILE) {
            const { createEphemeralExchange, deriveTransferKey, sealFileInfo, signObject } = require("../src/security");
            const peer = JSON.parse(fs.readFileSync(process.env.DROPSYNC_SMOKE_PEER_FILE, "utf8"));
            const bootstrap = await fetch(`${origin}/api/bootstrap`, localRequest).then((response) => response.json());
            const prepare = async () => {
              const ephemeral = createEphemeralExchange(), salt = crypto.randomBytes(32), id = crypto.randomUUID();
              const receiver = require("../src/utils").readJson(path.join(process.env.DROPSYNC_DATA_DIR, "identity.json"), null);
              const key = deriveTransferKey(ephemeral.privateKey, receiver.exchangePublicKey, salt, id);
              const meta = { version: 2, transferId: id, senderId: peer.deviceId, recipientId: bootstrap.self.deviceId,
                fileInfo: sealFileInfo(key, id, { fileName: "approval-smoke.txt", sha256: "0".repeat(64) }), size: 10, timestamp: Date.now(), chunkSize: 262144,
                ephemeralPublicKey: ephemeral.publicKey, salt: salt.toString("base64url"), noncePrefix: crypto.randomBytes(8).toString("base64url") };
              const response = await fetch(`${origin}/peer/transfers/prepare`, { method: "POST", headers: {
                "X-DropSync-Meta": Buffer.from(JSON.stringify(meta)).toString("base64url"), "X-DropSync-Signature": signObject(meta, peer.signingPrivateKey) } });
              const result = await response.json(); if (result.status !== "pending") throw new Error(`Approval did not wait: ${JSON.stringify(result)}`);
              return meta.transferId;
            };
            const waitModal = async () => {
              for (let i = 0; i < 100; i++) {
                if (await mainWindow.webContents.executeJavaScript("!document.querySelector('#ov-incoming').hidden")) return;
                await new Promise((resolve) => setTimeout(resolve, 100));
              }
              throw new Error("Incoming approval modal did not open");
            };
            await prepare(); await waitModal();
            await mainWindow.webContents.executeJavaScript("document.querySelector('#ov-incoming [data-close-modal]').click(); document.querySelector('#incomingBanner button').click()");
            await waitModal();
            await mainWindow.webContents.executeJavaScript("decideIncoming(false)");
            await prepare(); await waitModal();
            await mainWindow.webContents.executeJavaScript("decideIncoming(true)");
            const pending = await fetch(`${origin}/api/incoming`, localRequest).then((response) => response.json());
            if (pending.requests.length) throw new Error("Approval did not resolve");
            smokeLog("incoming modal verified: authenticated request -> close -> reopen -> decline / accept");
          }
          await new Promise((resolve) => setTimeout(resolve, 250));
          if (process.env.DROPSYNC_SMOKE_SCREENSHOT) fs.writeFileSync(process.env.DROPSYNC_SMOKE_SCREENSHOT, (await mainWindow.webContents.capturePage()).toPNG());
          console.log("DROPSYNC_SMOKE_OK: first-run device setup persisted; subsequent launches open dashboard; local service connected; renderer sandboxed; no Node globals");
          smokeLog("DROPSYNC_SMOKE_OK");
          shuttingDown = true; service.kill(); app.exit(0);
        } catch (error) { smokeLog(error.stack); console.error(error); shuttingDown = true; service.kill(); app.exit(1); }
      });
      mainWindow.loadURL(`${origin}/index.html#dashboard`);
    });
    service.on("exit", () => {
      if (!shuttingDown) {
        const error = startupError || "The local transfer service stopped. Restart DropSync to continue. If another service is running, close it first.";
        if (smokeTest) console.error(error);
        else dialog.showErrorBox("DropSync service stopped", error);
        app.quit();
      }
    });
  }).catch((error) => { dialog.showErrorBox("DropSync could not unlock local data", error.message); shuttingDown = true; service?.kill(); app.quit(); });
  app.on("before-quit", () => { shuttingDown = true; if (sleepBlocker !== undefined) powerSaveBlocker.stop(sleepBlocker); service?.kill(); });
  app.on("window-all-closed", () => app.quit());
}
